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
	maxLockedIPs     = 16384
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
	return fmt.Sprintf("触发防爆破保护：当前来源 (%s) 已被锁定，请在 %d 秒后重试", e.IP, e.RemainingSec)
}

// AuthFailureError carries remaining attempts before lockout.
type AuthFailureError struct {
	RemainingAttempts int
	MaxAttempts       int
}

func (e *AuthFailureError) Error() string {
	return fmt.Sprintf("认证凭据错误（剩余可尝试次数：%d/%d）", e.RemainingAttempts, e.MaxAttempts)
}

type ipAttemptRecord struct {
	failures     int
	strikes      int
	firstFailAt  time.Time
	lastFailAt   time.Time
	blockedUntil time.Time
}

// LockedIPInfo describes a currently locked client IP/subnet for the security audit UI.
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

// ExtractClientIP extracts the real client IP safely:
// 1. Only honors proxy headers when TrustProxy is enabled AND the direct TCP peer is a trusted loopback/private proxy.
// 2. Walks X-Forwarded-For right-to-left, returning the rightmost non-trusted IP so client-prepended spoofed IPs are ignored.
func (g *Guard) ExtractClientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		remoteHost = strings.TrimSpace(r.RemoteAddr)
	}
	peerAddr, peerOK := parseUnmappedAddr(remoteHost)

	cfg := g.cfgMgr.Get()
	if cfg.TrustProxy && peerOK && isTrustedProxyPeer(peerAddr) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			var lastValid string
			for i := len(parts) - 1; i >= 0; i-- {
				cand, ok := parseUnmappedAddr(strings.TrimSpace(parts[i]))
				if !ok {
					continue
				}
				lastValid = cand.String()
				if !isTrustedProxyPeer(cand) {
					return cand.String()
				}
			}
			if lastValid != "" {
				return lastValid
			}
		}
		if xri, ok := parseUnmappedAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); ok {
			return xri.String()
		}
	}

	if peerOK {
		return peerAddr.String()
	}
	if remoteHost != "" {
		return remoteHost
	}
	return "unknown"
}

func parseUnmappedAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isTrustedProxyPeer(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// rateLimitBucketKey groups IPv6 addresses by /64 subnet prefix so single-interface IPv6 rotation cannot evade lockouts.
func rateLimitBucketKey(clientIP string) string {
	addr, ok := parseUnmappedAddr(clientIP)
	if !ok {
		return clientIP
	}
	if addr.Is6() && !addr.IsLoopback() {
		if pfx, err := addr.Prefix(64); err == nil {
			return pfx.String()
		}
	}
	return addr.String()
}

// CheckLocked checks if an IP (or its IPv6 /64 prefix) is currently locked without consuming CPU on hashing.
func (g *Guard) CheckLocked(clientIP string) *LockoutError {
	key := rateLimitBucketKey(clientIP)
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.attempts[key]
	if !ok {
		return nil
	}
	if rec.blockedUntil.After(now) {
		rem := int64(rec.blockedUntil.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		return &LockoutError{
			IP:           key,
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
	bucketKey := rateLimitBucketKey(clientIP)

	// Fast path for repeated valid HTTP Basic Auth requests within 30s
	if !createSession && cfg.PasswordHash != "" {
		cacheKey := sha256.Sum256([]byte(bucketKey + "\x00" + username + "\x00" + password + "\x00" + cfg.AuthUsername + "\x00" + cfg.PasswordHash))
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
	if !valid {
		return nil, g.recordFailure(ctx, clientIP, username, cfg)
	}

	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if rec, ok := g.attempts[bucketKey]; ok {
		rec.failures = 0
		rec.blockedUntil = time.Time{}
	}

	if !createSession {
		cacheKey := sha256.Sum256([]byte(bucketKey + "\x00" + username + "\x00" + password + "\x00" + cfg.AuthUsername + "\x00" + cfg.PasswordHash))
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

// ValidateBearerToken checks optional static API Bearer token in constant time AND enforces anti-brute-force lockout on failures!
func (g *Guard) ValidateBearerToken(ctx context.Context, clientIP, candidate string) (bool, error) {
	cfg := g.cfgMgr.Get()
	if cfg.AuthToken == "" || candidate == "" {
		return false, nil
	}
	if lockErr := g.CheckLocked(clientIP); lockErr != nil {
		return false, lockErr
	}
	h1 := sha256.Sum256([]byte(candidate))
	h2 := sha256.Sum256([]byte(cfg.AuthToken))
	if subtle.ConstantTimeCompare(h1[:], h2[:]) == 1 {
		return true, nil
	}
	return false, g.recordFailure(ctx, clientIP, "api-token", cfg)
}

func (g *Guard) recordFailure(ctx context.Context, clientIP, actorLabel string, cfg config.Config) error {
	now := time.Now()
	bucketKey := rateLimitBucketKey(clientIP)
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
	rec, exists := g.attempts[bucketKey]
	if !exists {
		rec = &ipAttemptRecord{firstFailAt: now}
		g.attempts[bucketKey] = rec
	} else if now.Sub(rec.lastFailAt) > failureWindow {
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
		multiplier := 1 << minInt(rec.strikes-1, 6)
		lockDur := time.Duration(banMin*multiplier) * time.Minute
		if lockDur > 24*time.Hour {
			lockDur = 24 * time.Hour
		}
		rec.blockedUntil = now.Add(lockDur)
		g.lockoutTotal.Add(1)
		lockErr = &LockoutError{
			IP:           bucketKey,
			RemainingSec: int64(lockDur.Seconds()),
			Strikes:      rec.strikes,
		}
		g.pushAuditLocked(AuditEvent{
			Timestamp: now,
			Kind:      "lockout",
			IP:        bucketKey,
			Username:  truncateStr(actorLabel, 32),
			Detail:    fmt.Sprintf("连续失败 %d 次，触发第 %d 级封锁 (%s)", maxRetry, rec.strikes, lockDur),
		})
		log.Printf("[AUTH-BAN] 触发防爆破锁定 来源=%s 尝试标识=%q 锁定时长=%s", bucketKey, truncateStr(actorLabel, 32), lockDur)
	} else {
		remAttempts := maxRetry - failCount
		g.pushAuditLocked(AuditEvent{
			Timestamp: now,
			Kind:      "login_fail",
			IP:        bucketKey,
			Username:  truncateStr(actorLabel, 32),
			Detail:    fmt.Sprintf("凭据校验失败 (剩余尝试 %d/%d)", remAttempts, maxRetry),
		})
		log.Printf("[AUTH-WARN] 鉴权失败 来源=%s 尝试标识=%q (第 %d/%d 次)", bucketKey, truncateStr(actorLabel, 32), failCount, maxRetry)
	}
	g.mu.Unlock()

	if g.TarpitBase > 0 {
		delay := time.Duration(minInt(failCount, 6)) * g.TarpitBase
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}

	if lockErr != nil {
		return lockErr
	}
	return &AuthFailureError{
		RemainingAttempts: maxRetry - failCount,
		MaxAttempts:       maxRetry,
	}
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
	sess.ExpiresAt = now.Add(ttl)
	copySess := *sess
	return &copySess, true
}

func (g *Guard) DestroySession(token string) {
	if token == "" {
		return
	}
	g.mu.Lock()
	delete(g.sessions, token)
	g.mu.Unlock()
}

// InvalidateOtherSessions revokes all sessions except keepToken and clears Basic Auth cache.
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

// UnlockIP manually clears brute-force lockout state for a specific IP or IPv6 /64 bucket.
func (g *Guard) UnlockIP(targetIP, operatorIP string) bool {
	targetIP = strings.TrimSpace(targetIP)
	bucketKey := rateLimitBucketKey(targetIP)
	g.mu.Lock()
	defer g.mu.Unlock()
	_, okRaw := g.attempts[targetIP]
	_, okBucket := g.attempts[bucketKey]
	if okRaw || okBucket {
		delete(g.attempts, targetIP)
		delete(g.attempts, bucketKey)
		g.pushAuditLocked(AuditEvent{
			Timestamp: time.Now(),
			Kind:      "unlock",
			IP:        targetIP,
			Username:  g.cfgMgr.Get().AuthUsername,
			Detail:    fmt.Sprintf("管理员 (%s) 手动解除登录锁定", operatorIP),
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

// pruneAttemptsLocked purges expired records and, if needed, evicts ONLY unblocked entries first,
// guaranteeing that single-shot botnet probes cannot evict actively locked brute-force IPs!
func (g *Guard) pruneAttemptsLocked(now time.Time) {
	if len(g.attempts) < maxTrackedIPs {
		return
	}

	var oldestUnblockedKey string
	var oldestUnblockedAt time.Time
	var oldestLockedKey string
	var oldestLockedUntil time.Time
	lockedCount := 0

	for k, rec := range g.attempts {
		if rec.blockedUntil.After(now) {
			lockedCount++
			if oldestLockedKey == "" || rec.blockedUntil.Before(oldestLockedUntil) {
				oldestLockedKey = k
				oldestLockedUntil = rec.blockedUntil
			}
			continue
		}
		if now.Sub(rec.lastFailAt) > failureWindow {
			delete(g.attempts, k)
			continue
		}
		if oldestUnblockedKey == "" || rec.lastFailAt.Before(oldestUnblockedAt) {
			oldestUnblockedKey = k
			oldestUnblockedAt = rec.lastFailAt
		}
	}

	if len(g.attempts) >= maxTrackedIPs && oldestUnblockedKey != "" {
		delete(g.attempts, oldestUnblockedKey)
		return
	}
	if lockedCount >= maxLockedIPs && oldestLockedKey != "" {
		delete(g.attempts, oldestLockedKey)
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
