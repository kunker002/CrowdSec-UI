package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/config"
)

const (
	CookieName       = "crowdsec_ui_sid"
	maxTrackedIPs    = 4096
	maxActiveSession = 256
	failureWindow    = 10 * time.Minute
)

var (
	ErrLockedOut      = errors.New("账号登录尝试过于频繁，当前 IP 已被临时锁定")
	ErrInvalidCreds   = errors.New("用户名或密码错误")
	ErrServerBusyAuth = errors.New("当前认证请求繁忙，请稍后再试")
)

// LockoutError carries remaining lockout duration and retry metadata.
type LockoutError struct {
	IP           string
	RemainingSec int64
	Strikes      int
}

func (e *LockoutError) Error() string {
	return fmt.Sprintf("触发防爆破保护：当前 IP (%s) 已被锁定，请在 %d 秒后重试", e.IP, e.RemainingSec)
}

// AuthFailureError carries remaining attempts before lockout.
type AuthFailureError struct {
	RemainingAttempts int
	MaxAttempts       int
}

func (e *AuthFailureError) Error() string {
	return fmt.Sprintf("用户名或密码错误（剩余可尝试次数：%d/%d）", e.RemainingAttempts, e.MaxAttempts)
}

type ipAttemptRecord struct {
	failures     int
	strikes      int
	firstFailAt  time.Time
	lastFailAt   time.Time
	blockedUntil time.Time
}

// LockedIPInfo describes a currently locked client IP for the security audit UI.
type LockedIPInfo struct {
	IP           string    `json:"ip"`
	Failures     int       `json:"failures"`
	Strikes      int       `json:"strikes"`
	BlockedUntil time.Time `json:"blocked_until"`
	RemainingSec int64     `json:"remaining_sec"`
}

// AuditEvent logs recent login successes, failures, and brute-force lockouts.
type AuditEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"` // "login_ok", "login_fail", "lockout", "unlock", "pw_change"
	IP        string    `json:"ip"`
	Username  string    `json:"username"`
	Detail    string    `json:"detail"`
}

// Session represents an authenticated browser session.
type Session struct {
	Token     string
	Username  string
	ClientIP  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SecuritySummary exposes anti-brute-force metrics to authenticated admins.
type SecuritySummary struct {
	AuthEnabled       bool           `json:"auth_enabled"`
	Username          string         `json:"username"`
	UsingTempPassword bool           `json:"using_temp_password"`
	MaxRetry          int            `json:"max_retry"`
	BanMinutes        int            `json:"ban_minutes"`
	ActiveSessions    int            `json:"active_sessions"`
	TotalFailedLogins int64          `json:"total_failed_logins"`
	TotalLockouts     int64          `json:"total_lockouts"`
	LockedIPs         []LockedIPInfo `json:"locked_ips"`
	RecentEvents      []AuditEvent   `json:"recent_events"`
}

// Guard enforces credential verification, session lifecycle, and anti-brute-force rate limiting.
type Guard struct {
	cfgMgr     *config.Manager
	TarpitBase time.Duration // default 250ms; customizable in unit tests

	pbkdf2Sem chan struct{}

	mu         sync.Mutex
	attempts   map[string]*ipAttemptRecord
	sessions   map[string]*Session
	basicCache map[[32]byte]time.Time
	events     []AuditEvent

	failedTotal  atomic.Int64
	lockoutTotal atomic.Int64
}

func NewGuard(cfgMgr *config.Manager) *Guard {
	return &Guard{
		cfgMgr:     cfgMgr,
		TarpitBase: 250 * time.Millisecond,
		pbkdf2Sem:  make(chan struct{}, 8),
		attempts:   make(map[string]*ipAttemptRecord),
		sessions:   make(map[string]*Session),
		basicCache: make(map[[32]byte]time.Time),
	}
}

// ExtractClientIP extracts and normalizes the client IP safely.
func (g *Guard) ExtractClientIP(r *http.Request) string {
	cfg := g.cfgMgr.Get()
	if cfg.TrustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if first := normalizeIP(strings.TrimSpace(parts[0])); first != "" {
				return first
			}
		}
		if xri := normalizeIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	if norm := normalizeIP(host); norm != "" {
		return norm
	}
	return "unknown"
}

func normalizeIP(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	return addr.Unmap().String()
}

// CheckLocked checks if an IP is currently locked without consuming CPU on password hashing.
func (g *Guard) CheckLocked(clientIP string) *LockoutError {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.attempts[clientIP]
	if !ok {
		return nil
	}
	if rec.blockedUntil.After(now) {
		rem := int64(rec.blockedUntil.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		return &LockoutError{
			IP:           clientIP,
			RemainingSec: rem,
			Strikes:      rec.strikes,
		}
	}
	return nil
}

// Authenticate verifies username & password with constant-time comparison, progressive tarpit, and IP lockout.
func (g *Guard) Authenticate(ctx context.Context, clientIP, username, password string, createSession bool) (*Session, error) {
	if lockErr := g.CheckLocked(clientIP); lockErr != nil {
		return nil, lockErr
	}

	cfg := g.cfgMgr.Get()

	// Fast path for repeated valid HTTP Basic Auth requests within 30s
	if !createSession && cfg.PasswordHash != "" {
		cacheKey := sha256.Sum256([]byte(clientIP + "\x00" + username + "\x00" + password + "\x00" + cfg.AuthUsername + "\x00" + cfg.PasswordHash))
		now := time.Now()
		g.mu.Lock()
		if exp, ok := g.basicCache[cacheKey]; ok && exp.After(now) {
			g.mu.Unlock()
			return &Session{Username: cfg.AuthUsername, ClientIP: clientIP}, nil
		}
		g.mu.Unlock()
	}

	// Bound concurrent PBKDF2 computations against CPU exhaustion attacks
	select {
	case g.pbkdf2Sem <- struct{}{}:
		defer func() { <-g.pbkdf2Sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(3 * time.Second):
		return nil, ErrServerBusyAuth
	}

	valid := verifyConstantTime(username, password, cfg.AuthUsername, cfg.PasswordSalt, cfg.PasswordHash)
	now := time.Now()

	if !valid {
		g.failedTotal.Add(1)
		maxRetry := cfg.AuthMaxRetry
		if maxRetry < 2 {
			maxRetry = 5
		}
		banMin := cfg.AuthBanMinutes
		if banMin < 1 {
			banMin = 15
		}

		g.mu.Lock()
		g.pruneAttemptsLocked(now)
		rec, exists := g.attempts[clientIP]
		if !exists {
			rec = &ipAttemptRecord{firstFailAt: now}
			g.attempts[clientIP] = rec
		} else if now.Sub(rec.lastFailAt) > failureWindow {
			// Reset window if previous failures were long ago
			rec.failures = 0
			rec.firstFailAt = now
		}

		rec.failures++
		rec.lastFailAt = now
		failCount := rec.failures

		var lockErr *LockoutError
		if failCount >= maxRetry {
			rec.strikes++
			rec.failures = 0
			// Escalate lockout duration 2^(strikes-1), capped at 24h
			multiplier := 1 << minInt(rec.strikes-1, 6)
			lockDur := time.Duration(banMin*multiplier) * time.Minute
			if lockDur > 24*time.Hour {
				lockDur = 24 * time.Hour
			}
			rec.blockedUntil = now.Add(lockDur)
			g.lockoutTotal.Add(1)
			lockErr = &LockoutError{
				IP:           clientIP,
				RemainingSec: int64(lockDur.Seconds()),
				Strikes:      rec.strikes,
			}
			g.pushAuditLocked(AuditEvent{
				Timestamp: now,
				Kind:      "lockout",
				IP:        clientIP,
				Username:  truncateStr(username, 32),
				Detail:    fmt.Sprintf("连续失败 %d 次，触发第 %d 级封锁 (%s)", maxRetry, rec.strikes, lockDur),
			})
			log.Printf("[AUTH-BAN] 触发防爆破锁定 IP=%s 尝试账号=%q 锁定时长=%s", clientIP, truncateStr(username, 32), lockDur)
		} else {
			remAttempts := maxRetry - failCount
			g.pushAuditLocked(AuditEvent{
				Timestamp: now,
				Kind:      "login_fail",
				IP:        clientIP,
				Username:  truncateStr(username, 32),
				Detail:    fmt.Sprintf("密码校验失败 (剩余尝试 %d/%d)", remAttempts, maxRetry),
			})
			log.Printf("[AUTH-WARN] 登录失败 IP=%s 尝试账号=%q (第 %d/%d 次)", clientIP, truncateStr(username, 32), failCount, maxRetry)
		}
		g.mu.Unlock()

		// Progressive tarpit delay to throttle automated credential stuffing
		if g.TarpitBase > 0 {
			delay := time.Duration(minInt(failCount, 6)) * g.TarpitBase
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}

		if lockErr != nil {
			return nil, lockErr
		}
		return nil, &AuthFailureError{
			RemainingAttempts: maxRetry - failCount,
			MaxAttempts:       maxRetry,
		}
	}

	// Valid credentials!
	g.mu.Lock()
	defer g.mu.Unlock()

	if rec, ok := g.attempts[clientIP]; ok {
		rec.failures = 0
		rec.blockedUntil = time.Time{}
	}

	if !createSession {
		cacheKey := sha256.Sum256([]byte(clientIP + "\x00" + username + "\x00" + password + "\x00" + cfg.AuthUsername + "\x00" + cfg.PasswordHash))
		if len(g.basicCache) > 512 {
			g.basicCache = make(map[[32]byte]time.Time)
		}
		g.basicCache[cacheKey] = now.Add(30 * time.Second)
		return &Session{Username: cfg.AuthUsername, ClientIP: clientIP}, nil
	}

	g.pruneSessionsLocked(now)
	token := randomHexToken(32)
	ttl := time.Duration(cfg.SessionTTLHours) * time.Hour
	if ttl < time.Hour {
		ttl = 24 * time.Hour
	}
	sess := &Session{
		Token:     token,
		Username:  cfg.AuthUsername,
		ClientIP:  clientIP,
		CreatedAt: now,
		ExpiresAt: now.Add(ttl),
	}
	g.sessions[token] = sess
	g.pushAuditLocked(AuditEvent{
		Timestamp: now,
		Kind:      "login_ok",
		IP:        clientIP,
		Username:  cfg.AuthUsername,
		Detail:    "登录成功",
	})
	return sess, nil
}

// ValidateSession checks cookie session validity and extends sliding expiration.
func (g *Guard) ValidateSession(token string) (*Session, bool) {
	token = strings.TrimSpace(token)
	if len(token) < 32 {
		return nil, false
	}
	now := time.Now()
	cfg := g.cfgMgr.Get()
	ttl := time.Duration(cfg.SessionTTLHours) * time.Hour
	if ttl < time.Hour {
		ttl = 24 * time.Hour
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	sess, ok := g.sessions[token]
	if !ok {
		return nil, false
	}
	if !sess.ExpiresAt.After(now) {
		delete(g.sessions, token)
		return nil, false
	}
	// Sliding session renewal
	sess.ExpiresAt = now.Add(ttl)
	copySess := *sess
	return &copySess, true
}

// ValidateBearerToken checks optional static API Bearer token in constant time (also honoring IP lockout).
func (g *Guard) ValidateBearerToken(clientIP, candidate string) bool {
	cfg := g.cfgMgr.Get()
	if cfg.AuthToken == "" || candidate == "" {
		return false
	}
	if g.CheckLocked(clientIP) != nil {
		return false
	}
	h1 := sha256.Sum256([]byte(candidate))
	h2 := sha256.Sum256([]byte(cfg.AuthToken))
	return subtle.ConstantTimeCompare(h1[:], h2[:]) == 1
}

func (g *Guard) DestroySession(token string) {
	if token == "" {
		return
	}
	g.mu.Lock()
	delete(g.sessions, token)
	g.mu.Unlock()
}

// InvalidateOtherSessions revokes all sessions except keepToken and clears Basic Auth cache (e.g. after password change).
func (g *Guard) InvalidateOtherSessions(keepToken, username, ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, s := range g.sessions {
		if k != keepToken {
			delete(g.sessions, k)
		} else if username != "" {
			s.Username = username
		}
	}
	g.basicCache = make(map[[32]byte]time.Time)
	g.pushAuditLocked(AuditEvent{
		Timestamp: time.Now(),
		Kind:      "pw_change",
		IP:        ip,
		Username:  username,
		Detail:    "管理员修改了登录凭据，其余会话已失效",
	})
}

// UnlockIP manually clears brute-force lockout state for a specific IP.
func (g *Guard) UnlockIP(targetIP, operatorIP string) bool {
	targetIP = strings.TrimSpace(targetIP)
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.attempts[targetIP]; ok {
		delete(g.attempts, targetIP)
		g.pushAuditLocked(AuditEvent{
			Timestamp: time.Now(),
			Kind:      "unlock",
			IP:        targetIP,
			Username:  g.cfgMgr.Get().AuthUsername,
			Detail:    fmt.Sprintf("管理员 (%s) 手动解除 IP 登录锁定", operatorIP),
		})
		return true
	}
	return false
}

func (g *Guard) Summary() SecuritySummary {
	now := time.Now()
	pub := g.cfgMgr.Public()

	g.mu.Lock()
	defer g.mu.Unlock()

	g.pruneSessionsLocked(now)
	var locked []LockedIPInfo
	for ip, rec := range g.attempts {
		if rec.blockedUntil.After(now) {
			locked = append(locked, LockedIPInfo{
				IP:           ip,
				Failures:     rec.failures,
				Strikes:      rec.strikes,
				BlockedUntil: rec.blockedUntil,
				RemainingSec: int64(rec.blockedUntil.Sub(now).Seconds()),
			})
		}
	}

	events := make([]AuditEvent, len(g.events))
	copy(events, g.events)

	return SecuritySummary{
		AuthEnabled:       pub.AuthEnabled,
		Username:          pub.AuthUsername,
		UsingTempPassword: pub.UsingTempPW,
		MaxRetry:          pub.AuthMaxRetry,
		BanMinutes:        pub.AuthBanMinutes,
		ActiveSessions:    len(g.sessions),
		TotalFailedLogins: g.failedTotal.Load(),
		TotalLockouts:     g.lockoutTotal.Load(),
		LockedIPs:         locked,
		RecentEvents:      events,
	}
}

func (g *Guard) pruneAttemptsLocked(now time.Time) {
	if len(g.attempts) < maxTrackedIPs {
		return
	}
	var oldestIP string
	var oldestTime time.Time
	for ip, rec := range g.attempts {
		if !rec.blockedUntil.After(now) && now.Sub(rec.lastFailAt) > failureWindow {
			delete(g.attempts, ip)
			continue
		}
		if oldestIP == "" || rec.lastFailAt.Before(oldestTime) {
			oldestIP = ip
			oldestTime = rec.lastFailAt
		}
	}
	if len(g.attempts) >= maxTrackedIPs && oldestIP != "" {
		delete(g.attempts, oldestIP)
	}
}

func (g *Guard) pruneSessionsLocked(now time.Time) {
	var oldestTok string
	var oldestCreated time.Time
	for tok, s := range g.sessions {
		if !s.ExpiresAt.After(now) {
			delete(g.sessions, tok)
			continue
		}
		if oldestTok == "" || s.CreatedAt.Before(oldestCreated) {
			oldestTok = tok
			oldestCreated = s.CreatedAt
		}
	}
	if len(g.sessions) >= maxActiveSession && oldestTok != "" {
		delete(g.sessions, oldestTok)
	}
}

func (g *Guard) pushAuditLocked(ev AuditEvent) {
	g.events = append([]AuditEvent{ev}, g.events...)
	if len(g.events) > 50 {
		g.events = g.events[:50]
	}
}

func verifyConstantTime(inputUser, inputPass, expectedUser, saltHex, expectedHashHex string) bool {
	u1 := sha256.Sum256([]byte(inputUser))
	u2 := sha256.Sum256([]byte(expectedUser))
	userMatch := subtle.ConstantTimeCompare(u1[:], u2[:])

	expectedBytes, err1 := hex.DecodeString(expectedHashHex)
	derivedBytes, err2 := config.DerivePasswordWithSalt(inputPass, saltHex)
	if err1 != nil || err2 != nil || len(expectedBytes) != 32 || len(derivedBytes) != 32 {
		return false
	}
	passMatch := subtle.ConstantTimeCompare(derivedBytes, expectedBytes)
	return (userMatch & passMatch) == 1
}

func randomHexToken(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
