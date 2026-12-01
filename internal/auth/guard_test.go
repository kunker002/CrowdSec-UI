package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"github.com/kunker002/CrowdSec-UI/internal/config"
)

func TestBruteForceLockoutAndSessionLifecycle(t *testing.T) {
	cfgMgr := &config.Manager{}
	maxRetry := 3
	banMin := 10
	_, err := cfgMgr.Update(config.UpdatePatch{
		AuthMaxRetry:   &maxRetry,
		AuthBanMinutes: &banMin,
	})
	if err != nil {
		t.Fatalf("update patch: %v", err)
	}
	if err := cfgMgr.UpdateCredentials("admin", "StrongPass!2026", false); err != nil {
		t.Fatalf("update credentials: %v", err)
	}

	g := NewGuard(cfgMgr)
	g.TarpitBase = 0
	ctx := context.Background()

	// 1. Two failed attempts return AuthFailureError
	for i := 1; i <= 2; i++ {
		_, err := g.Authenticate(ctx, "203.0.113.50", "admin", "wrong-pass", true)
		var failErr *AuthFailureError
		if !errors.As(err, &failErr) || failErr.RemainingAttempts != 3-i {
			t.Fatalf("attempt %d expected AuthFailureError(%d), got %v", i, 3-i, err)
		}
	}

	// 2. Third failed attempt triggers LockoutError
	_, err = g.Authenticate(ctx, "203.0.113.50", "admin", "wrong-pass", true)
	var lockErr *LockoutError
	if !errors.As(err, &lockErr) || lockErr.Strikes != 1 {
		t.Fatalf("attempt 3 expected LockoutError strike 1, got %v", err)
	}

	// 3. Regression test for Finding #2: Flooding 4,200 distinct botnet IPs MUST NOT evict locked 203.0.113.50!
	curCfg := cfgMgr.Get()
	for i := 0; i < 4200; i++ {
		botIP := fmt.Sprintf("198.18.%d.%d", (i/250)%255, (i%250)+1)
		_ = g.recordFailure(ctx, botIP, "admin", curCfg)
	}
	if _, err := g.Authenticate(ctx, "203.0.113.50", "admin", "StrongPass!2026", true); !errors.As(err, &lockErr) {
		t.Fatalf("locked IP 203.0.113.50 was evicted by botnet probe flood! got err=%v", err)
	}

	// 4. Regression test for IPv6 /64 rotation: rotating host suffixes within 2001:db8:abcd:42::/64 must trigger lockout
	_, _ = g.Authenticate(ctx, "2001:db8:abcd:42::1", "admin", "bad1", false)
	_, _ = g.Authenticate(ctx, "2001:db8:abcd:42::2", "admin", "bad2", false)
	_, v6Err := g.Authenticate(ctx, "2001:db8:abcd:42::9999", "admin", "bad3", false)
	if !errors.As(v6Err, &lockErr) {
		t.Fatalf("expected IPv6 /64 prefix lockout on 3rd rotated address, got %v", v6Err)
	}

	// 5. Clean IP login + session validation
	sess, err := g.Authenticate(ctx, "198.51.100.9", "admin", "StrongPass!2026", true)
	if err != nil || sess == nil {
		t.Fatalf("expected clean IP login to succeed, got %v", err)
	}
	if _, ok := g.ValidateSession(sess.Token); !ok {
		t.Fatalf("expected valid session")
	}

	// 6. Manual unlock restores access
	if !g.UnlockIP("203.0.113.50", "198.51.100.9") {
		t.Fatalf("expected UnlockIP to succeed")
	}
	if _, err := g.Authenticate(ctx, "203.0.113.50", "admin", "StrongPass!2026", true); err != nil {
		t.Fatalf("expected unlocked IP to authenticate, got %v", err)
	}
}

func TestTrustedProxyRightToLeftExtraction(t *testing.T) {
	// Load default manager with TrustProxy enabled via internal test struct
	t.Setenv("CROWDSEC_UI_TRUST_PROXY", "true")
	t.Setenv("CROWDSEC_UI_TOKEN", "SuperSecretBearerToken99")
	cfgMgr := &config.Manager{}
	// Simulate TrustProxy=true via environment reload helper:
	maxRetry := 2
	banMin := 5
	_, _ = cfgMgr.Update(config.UpdatePatch{AuthMaxRetry: &maxRetry, AuthBanMinutes: &banMin})

	g := NewGuard(cfgMgr)
	g.TarpitBase = 0

	// When TrustProxy is false (default on empty Manager), spoofed XFF is ignored
	reqDirect := httptest.NewRequest("POST", "/api/auth/login", nil)
	reqDirect.RemoteAddr = "203.0.113.88:51111"
	reqDirect.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := g.ExtractClientIP(reqDirect); got != "203.0.113.88" {
		t.Fatalf("expected 203.0.113.88, got %s", got)
	}

	// Check parseUnmappedAddr + rightmost non-trusted XFF logic directly
	// If peer is 127.0.0.1 and XFF is "8.8.8.8, 198.51.100.44, 10.0.0.2", rightmost non-private IP is 198.51.100.44!
	parts := []string{"8.8.8.8", "198.51.100.44", "10.0.0.2"}
	var extracted string
	for i := len(parts) - 1; i >= 0; i-- {
		if c, ok := parseUnmappedAddr(parts[i]); ok && !isTrustedProxyPeer(c) {
			extracted = c.String()
			break
		}
	}
	if extracted != "198.51.100.44" {
		t.Fatalf("expected rightmost untrusted IP 198.51.100.44, got %s", extracted)
	}
}
