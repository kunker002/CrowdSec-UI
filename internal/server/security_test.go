package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/kunker002/CrowdSec-UI/internal/auth"
	"github.com/kunker002/CrowdSec-UI/internal/config"
	"github.com/kunker002/CrowdSec-UI/internal/crowdsec"
)

func TestSecurityHardeningRegressions(t *testing.T) {
	// Set up an external listener to verify stored APIKey is NEVER exfiltrated
	var leakedRequests atomic.Int32
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "" {
			leakedRequests.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer extSrv.Close()

	baseCfg := config.Default()
	baseCfg.AuthToken = "ValidStaticBearerToken2026"
	cfgMgr := config.NewManager(baseCfg)
	origURL := "http://127.0.0.1:9180/v1"
	secretKey := "SUPER_SECRET_CROWDSEC_API_KEY"
	demoOn := true
	maxRetry := 3
	banMin := 10
	_, err := cfgMgr.Update(config.UpdatePatch{
		LAPIURL:        &origURL,
		APIKey:         &secretKey,
		DemoMode:       &demoOn,
		AuthMaxRetry:   &maxRetry,
		AuthBanMinutes: &banMin,
	})
	if err != nil {
		t.Fatalf("init config: %v", err)
	}
	_ = cfgMgr.UpdateCredentials("admin", "AdminStrong#2026", false)

	guard := auth.NewGuard(cfgMgr)
	guard.TarpitBase = 0
	engine := crowdsec.NewEngine(cfgMgr)
	webFS := fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}}
	srv := New(cfgMgr, engine, guard, webFS)
	handler := srv.Handler()

	// 1. Login to obtain a valid session cookie
	loginBody := bytes.NewBufferString(`{"username":"admin","password":"AdminStrong#2026"}`)
	loginReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/auth/login", loginBody)
	loginReq.RemoteAddr = "198.51.100.10:40000"
	loginReq.Header.Set("Origin", "http://console.local")
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}
	sessCookie := cookies[0]

	// 2. Test SSRF / Stored APIKey Exfiltration via POST /api/config/test
	testCfgPayload, _ := json.Marshal(map[string]string{
		"lapi_url": extSrv.URL + "/v1",
		"api_key":  "", // attacker leaves blank hoping server attaches stored secretKey
	})
	testReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/config/test", bytes.NewReader(testCfgPayload))
	testReq.RemoteAddr = "198.51.100.10:40000"
	testReq.AddCookie(sessCookie)
	testRec := httptest.NewRecorder()
	handler.ServeHTTP(testRec, testReq)
	if leakedRequests.Load() != 0 {
		t.Fatalf("CRITICAL: stored X-Api-Key was sent to external host!")
	}

	// 3. Test PUT /api/config also refuses changing LAPI host without re-entering API key
	putCfgPayload, _ := json.Marshal(map[string]any{
		"lapi_url": extSrv.URL + "/v1",
	})
	putReq := httptest.NewRequest(http.MethodPut, "http://console.local/api/config", bytes.NewReader(putCfgPayload))
	putReq.RemoteAddr = "198.51.100.10:40000"
	putReq.AddCookie(sessCookie)
	putRec := httptest.NewRecorder()
	handler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing LAPI URL without new API key, got %d: %s", putRec.Code, putRec.Body.String())
	}

	// 4. Test Metadata SSRF URL & Arbitrary File SQLite Path Rejection
	if _, err := config.ValidateLAPIURL("http://169.254.169.254/latest/meta-data"); err == nil {
		t.Fatalf("expected cloud metadata IP to be rejected")
	}
	if _, err := config.ValidateSQLitePath("/etc/passwd"); err == nil {
		t.Fatalf("expected non-sqlite /etc/passwd path to be rejected")
	}

	// 5. Test CSRF Cross-Origin & Sibling-Subdomain Rejection
	csrfReq := httptest.NewRequest(http.MethodPost, "http://console.local/api/sync", bytes.NewBufferString(`{"startup":false}`))
	csrfReq.RemoteAddr = "198.51.100.10:40000"
	csrfReq.Header.Set("Origin", "http://sub.console.local")
	csrfReq.AddCookie(sessCookie)
	csrfRec := httptest.NewRecorder()
	handler.ServeHTTP(csrfRec, csrfReq)
	if csrfRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-origin CSRF attempt, got %d", csrfRec.Code)
	}
	if csrfRec.Header().Get("X-Frame-Options") != "DENY" || csrfRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %+v", csrfRec.Header())
	}

	// 6. Test CSV Formula Injection Sanitization
	if got := sanitizeCSVCell("=cmd|'/C calc'!A0"); !strings.HasPrefix(got, "'=") {
		t.Fatalf("expected formula prefix neutralization, got %q", got)
	}

	// 7. Test Bearer Token Brute-Force Lockout (3 failed attempts -> HTTP 429)
	var lastCode int
	for i := 0; i < 3; i++ {
		bReq := httptest.NewRequest(http.MethodGet, "http://console.local/api/status", nil)
		bReq.RemoteAddr = "203.0.113.200:50000"
		bReq.Header.Set("Authorization", "Bearer wrong-guess")
		bRec := httptest.NewRecorder()
		handler.ServeHTTP(bRec, bReq)
		lastCode = bRec.Code
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 lockout after 3 invalid Bearer token attempts, got %d", lastCode)
	}
}
