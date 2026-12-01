package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kunker002/CrowdSec-UI/internal/auth"
	"github.com/kunker002/CrowdSec-UI/internal/config"
	"github.com/kunker002/CrowdSec-UI/internal/crowdsec"
)

type Server struct {
	cfgMgr *config.Manager
	engine *crowdsec.Engine
	guard  *auth.Guard
	webFS  fs.FS
}

func New(cfgMgr *config.Manager, engine *crowdsec.Engine, guard *auth.Guard, webFS fs.FS) *Server {
	return &Server{
		cfgMgr: cfgMgr,
		engine: engine,
		guard:  guard,
		webFS:  webFS,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Authentication & anti-brute-force endpoints
	mux.HandleFunc("GET /api/auth/me", s.handleAuthMe)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)
	mux.HandleFunc("GET /api/auth/security", s.handleAuthSecurity)
	mux.HandleFunc("POST /api/auth/password", s.handleAuthChangePassword)
	mux.HandleFunc("DELETE /api/auth/locks", s.handleAuthUnlockIP)

	// CrowdSec business API endpoints
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/decisions", s.handleListDecisions)
	mux.HandleFunc("GET /api/decisions/check", s.handleCheckIP)
	mux.HandleFunc("POST /api/decisions", s.handleAddDecision)
	mux.HandleFunc("DELETE /api/decisions", s.handleDeleteDecision)
	mux.HandleFunc("POST /api/sync", s.handleForceSync)
	mux.HandleFunc("GET /api/alerts", s.handleListAlerts)
	mux.HandleFunc("GET /api/events", s.handleSSE)
	mux.HandleFunc("GET /api/config", s.handleGetConfig)
	mux.HandleFunc("PUT /api/config", s.handleUpdateConfig)
	mux.HandleFunc("POST /api/config/test", s.handleTestConfig)

	fileServer := http.FileServer(http.FS(s.webFS))
	mux.Handle("/", fileServer)

	return s.securityHeadersMiddleware(s.csrfOriginMiddleware(s.authMiddleware(mux)))
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

// csrfOriginMiddleware enforces strict same-origin verification on state-changing API requests,
// defending against both cross-site and sibling-subdomain CSRF attacks.
func (s *Server) csrfOriginMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
				if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
					writeError(w, http.StatusForbidden, "安全策略拒绝跨源状态修改请求 (Sec-Fetch-Site)")
					return
				}
				if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
					u, err := url.Parse(origin)
					if err != nil || !strings.EqualFold(u.Host, r.Host) {
						writeError(w, http.StatusForbidden, "安全策略拒绝跨源请求 (Origin mismatch)")
						return
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !strings.HasPrefix(path, "/api/") ||
			path == "/api/auth/me" ||
			path == "/api/auth/login" ||
			path == "/api/auth/logout" {
			next.ServeHTTP(w, r)
			return
		}

		cfg := s.cfgMgr.Get()
		if !cfg.AuthEnabled {
			next.ServeHTTP(w, r)
			return
		}

		clientIP := s.guard.ExtractClientIP(r)

		// 1. Check session cookie (HttpOnly SameSite=Strict)
		if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
			if _, ok := s.guard.ValidateSession(c.Value); ok {
				next.ServeHTTP(w, r)
				return
			}
		}

		// 2. Check optional static Bearer / X-Auth-Token (brute-force protected!)
		var candidateToken string
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			candidateToken = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		} else if xTok := strings.TrimSpace(r.Header.Get("X-Auth-Token")); xTok != "" {
			candidateToken = xTok
		}
		if candidateToken != "" {
			ok, err := s.guard.ValidateBearerToken(r.Context(), clientIP, candidateToken)
			if ok {
				next.ServeHTTP(w, r)
				return
			}
			if err != nil {
				s.writeAuthErr(w, err)
				return
			}
		}

		// 3. Check HTTP Basic Auth (brute-force protected!)
		if user, pass, hasBasic := r.BasicAuth(); hasBasic {
			_, err := s.guard.Authenticate(r.Context(), clientIP, user, pass, false)
			if err == nil {
				next.ServeHTTP(w, r)
				return
			}
			s.writeAuthErr(w, err)
			return
		}

		if strings.Contains(strings.ToLower(r.UserAgent()), "curl/") {
			w.Header().Set("WWW-Authenticate", `Basic realm="CrowdSec-UI"`)
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":            false,
			"auth_required": true,
			"error":         "未登录或会话已过期，请先登录控制台",
		})
	})
}

func (s *Server) writeAuthErr(w http.ResponseWriter, err error) {
	var lockErr *auth.LockoutError
	if errors.As(err, &lockErr) {
		w.Header().Set("Retry-After", strconv.FormatInt(lockErr.RemainingSec, 10))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"ok":              false,
			"locked":          true,
			"retry_after_sec": lockErr.RemainingSec,
			"strikes":         lockErr.Strikes,
			"error":           lockErr.Error(),
		})
		return
	}
	var failErr *auth.AuthFailureError
	if errors.As(err, &failErr) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"ok":                 false,
			"remaining_attempts": failErr.RemainingAttempts,
			"max_attempts":       failErr.MaxAttempts,
			"error":              failErr.Error(),
		})
		return
	}
	writeError(w, http.StatusUnauthorized, err.Error())
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	pub := s.cfgMgr.Public()
	clientIP := s.guard.ExtractClientIP(r)

	if !pub.AuthEnabled {
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_enabled":  false,
			"authenticated": true,
			"username":      pub.AuthUsername,
			"client_ip":     clientIP,
		})
		return
	}

	if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
		if sess, ok := s.guard.ValidateSession(c.Value); ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"auth_enabled":        true,
				"authenticated":       true,
				"username":            sess.Username,
				"using_temp_password": pub.UsingTempPW,
				"client_ip":           clientIP,
			})
			return
		}
	}

	resp := map[string]any{
		"auth_enabled":  true,
		"authenticated": false,
		"client_ip":     clientIP,
		"max_retry":     pub.AuthMaxRetry,
		"ban_minutes":   pub.AuthBanMinutes,
	}
	if lockErr := s.guard.CheckLocked(clientIP); lockErr != nil {
		resp["locked"] = true
		resp["retry_after_sec"] = lockErr.RemainingSec
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	if !cfg.AuthEnabled {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": cfg.AuthUsername})
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "登录请求格式无效")
		return
	}

	clientIP := s.guard.ExtractClientIP(r)
	sess, err := s.guard.Authenticate(r.Context(), clientIP, strings.TrimSpace(req.Username), req.Password, true)
	if err != nil {
		s.writeAuthErr(w, err)
		return
	}

	ttlHours := cfg.SessionTTLHours
	if ttlHours < 1 {
		ttlHours = 24
	}
	isHTTPS := r.TLS != nil || (cfg.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CookieName,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   ttlHours * 3600,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"username":            sess.Username,
		"using_temp_password": s.cfgMgr.Public().UsingTempPW,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
		s.guard.DestroySession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthSecurity(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.guard.Summary())
}

func (s *Server) handleAuthChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
		MaxRetry        *int   `json:"max_retry"`
		BanMinutes      *int   `json:"ban_minutes"`
		Persist         bool   `json:"persist"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数无效")
		return
	}

	cfg := s.cfgMgr.Get()
	clientIP := s.guard.ExtractClientIP(r)

	if _, err := s.guard.Authenticate(r.Context(), clientIP, cfg.AuthUsername, req.CurrentPassword, false); err != nil {
		var lockErr *auth.LockoutError
		if errors.As(err, &lockErr) {
			s.writeAuthErr(w, lockErr)
			return
		}
		writeError(w, http.StatusUnauthorized, "当前原密码验证失败: "+err.Error())
		return
	}

	if req.NewPassword != "" {
		if len(req.NewPassword) < 8 {
			writeError(w, http.StatusBadRequest, "新密码长度至少需要 8 位字符")
			return
		}
		targetUser := strings.TrimSpace(req.NewUsername)
		if targetUser == "" {
			targetUser = cfg.AuthUsername
		}
		if err := s.cfgMgr.UpdateCredentials(targetUser, req.NewPassword, req.Persist); err != nil {
			writeError(w, http.StatusInternalServerError, "保存新凭据失败: "+err.Error())
			return
		}
		var keepTok string
		if c, err := r.Cookie(auth.CookieName); err == nil {
			keepTok = c.Value
		}
		s.guard.InvalidateOtherSessions(keepTok, targetUser, clientIP)
	}

	if req.MaxRetry != nil || req.BanMinutes != nil {
		_, err := s.cfgMgr.Update(config.UpdatePatch{
			AuthMaxRetry:   req.MaxRetry,
			AuthBanMinutes: req.BanMinutes,
			Persist:        req.Persist,
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "更新防爆破策略失败: "+err.Error())
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "账号密码与安全策略已更新",
		"summary": s.guard.Summary(),
	})
}

func (s *Server) handleAuthUnlockIP(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeError(w, http.StatusBadRequest, "请指定要解锁的 IP")
		return
	}
	operatorIP := s.guard.ExtractClientIP(r)
	s.guard.UnlockIP(ip, operatorIP)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": fmt.Sprintf("已解除 IP %s 的登录锁定", ip),
		"summary": s.guard.Summary(),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.Status())
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.Stats())
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))

	pageSize := parseInt(q.Get("page_size"), 25)
	page := parseInt(q.Get("page"), 1)
	if format == "csv" || format == "json_export" {
		page = 1
		pageSize = 10000
	}

	dq := crowdsec.DecisionQuery{
		ScopeTab: q.Get("scope_tab"),
		Origin:   q.Get("origin"),
		Scenario: q.Get("scenario"),
		Type:     q.Get("type"),
		Country:  q.Get("country"),
		Search:   q.Get("q"),
		SortBy:   q.Get("sort"),
		Page:     page,
		PageSize: pageSize,
	}

	res := s.engine.QueryDecisions(dq)

	if format == "csv" {
		filename := fmt.Sprintf("crowdsec-decisions-%s.csv", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		_, _ = w.Write([]byte("\xEF\xBB\xBF"))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"ID", "IP/Range", "Scope", "Type", "Origin", "Scenario", "Country", "ASN", "Remaining", "Until"})
		for _, d := range res.Items {
			_ = cw.Write([]string{
				strconv.FormatInt(d.ID, 10),
				sanitizeCSVCell(d.Value),
				sanitizeCSVCell(d.Scope),
				sanitizeCSVCell(d.Type),
				sanitizeCSVCell(d.Origin),
				sanitizeCSVCell(d.Scenario),
				sanitizeCSVCell(d.Country),
				sanitizeCSVCell(d.ASName),
				sanitizeCSVCell(d.Duration),
				d.Until.Format(time.RFC3339),
			})
		}
		cw.Flush()
		return
	}

	if format == "json_export" {
		filename := fmt.Sprintf("crowdsec-decisions-%s.json", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res.Items)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

// sanitizeCSVCell neutralizes spreadsheet formula injection (=, +, -, @, tab, CR).
func sanitizeCSVCell(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func (s *Server) handleCheckIP(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	res, err := s.engine.CheckIP(r.Context(), ip)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAddDecision(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IP       string `json:"ip"`
		Duration string `json:"duration"`
		Reason   string `json:"reason"`
		Type     string `json:"type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "请求 JSON 格式错误")
		return
	}
	msg, err := s.engine.AddBan(r.Context(), body.IP, body.Duration, body.Reason, body.Type)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
	})
}

func (s *Server) handleDeleteDecision(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	id := int64(parseInt(q.Get("id"), 0))
	msg, err := s.engine.Unban(r.Context(), ip, id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": msg,
	})
}

func (s *Server) handleForceSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Startup bool `json:"startup"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body)
	s.engine.TriggerResync(body.Startup)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "已触发后台同步任务",
	})
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	aq := crowdsec.AlertQuery{
		Search:   q.Get("q"),
		Country:  q.Get("country"),
		Scenario: q.Get("scenario"),
		Page:     parseInt(q.Get("page"), 1),
		PageSize: parseInt(q.Get("page_size"), 50),
	}
	res, err := s.engine.QueryAlerts(r.Context(), aq)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "当前连接不支持流式推送 (SSE)")
		return
	}

	ch, history, unsubscribe, err := s.engine.SubscribeSSE()
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	defer unsubscribe()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	if histBytes, mErr := json.Marshal(history); mErr == nil {
		fmt.Fprintf(w, "event: history\ndata: %s\n\n", histBytes)
		flusher.Flush()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if data, mErr := json.Marshal(ev); mErr == nil {
				fmt.Fprintf(w, "event: stream\ndata: %s\n\n", data)
				flusher.Flush()
			}
		case <-ticker.C:
			st := s.engine.Status()
			if data, mErr := json.Marshal(st); mErr == nil {
				fmt.Fprintf(w, "event: heartbeat\ndata: %s\n\n", data)
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.cfgMgr.Public())
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var patch config.UpdatePatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "配置 JSON 格式错误")
		return
	}
	_, err := s.cfgMgr.Update(patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("更新配置被拒绝: %v", err))
		return
	}
	s.engine.TriggerResync(true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"config": s.cfgMgr.Public(),
	})
}

func (s *Server) handleTestConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		LAPIURL    string `json:"lapi_url"`
		APIKey     string `json:"api_key"`
		SQLitePath string `json:"sqlite_path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求参数无效")
		return
	}
	out := s.engine.TestConnection(r.Context(), req.LAPIURL, req.APIKey, req.SQLitePath)
	writeJSON(w, http.StatusOK, out)
}

func parseInt(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{
		"ok":    false,
		"error": msg,
	})
}
