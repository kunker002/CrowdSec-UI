package auth

import (
	"context"
	"errors"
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
	g.TarpitBase = 0 // disable artificial sleep during unit tests
	ctx := context.Background()

	// 1. Two failed attempts should return AuthFailureError with decreasing RemainingAttempts
	for i := 1; i <= 2; i++ {
		_, err := g.Authenticate(ctx, "203.0.113.50", "admin", "wrong-pass", true)
		var failErr *AuthFailureError
		if !errors.As(err, &failErr) {
			t.Fatalf("attempt %d expected AuthFailureError, got %v", i, err)
		}
		if failErr.RemainingAttempts != 3-i {
			t.Fatalf("attempt %d expected %d remaining, got %d", i, 3-i, failErr.RemainingAttempts)
		}
	}

	// 2. Third failed attempt hits MaxRetry (3) -> triggers LockoutError!
	_, err = g.Authenticate(ctx, "203.0.113.50", "admin", "wrong-pass", true)
	var lockErr *LockoutError
	if !errors.As(err, &lockErr) {
		t.Fatalf("attempt 3 expected LockoutError, got %v", err)
	}
	if lockErr.Strikes != 1 || lockErr.RemainingSec <= 0 {
		t.Fatalf("unexpected lockout metadata: %+v", lockErr)
	}

	// 3. Even with the CORRECT password, locked IP 203.0.113.50 must still be rejected immediately!
	if _, err := g.Authenticate(ctx, "203.0.113.50", "admin", "StrongPass!2026", true); !errors.As(err, &lockErr) {
		t.Fatalf("expected locked IP to reject valid credentials while locked, got %v", err)
	}

	// 4. Another IP (198.51.100.9) is unaffected and can log in normally
	sess, err := g.Authenticate(ctx, "198.51.100.9", "admin", "StrongPass!2026", true)
	if err != nil || sess == nil || sess.Token == "" {
		t.Fatalf("expected clean IP login to succeed, got sess=%v err=%v", sess, err)
	}
	if _, ok := g.ValidateSession(sess.Token); !ok {
		t.Fatalf("expected session token to be valid")
	}

	// 5. Verify spoofed X-Forwarded-For is ignored when TrustProxy is false
	req := httptest.NewRequest("POST", "/api/auth/login", nil)
	req.RemoteAddr = "203.0.113.50:54321"
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	if gotIP := g.ExtractClientIP(req); gotIP != "203.0.113.50" {
		t.Fatalf("expected spoofed XFF to be ignored when TrustProxy=false, got %s", gotIP)
	}

	// 6. Admin manual unlock restores access for 203.0.113.50
	if !g.UnlockIP("203.0.113.50", "198.51.100.9") {
		t.Fatalf("expected UnlockIP to return true")
	}
	if _, err := g.Authenticate(ctx, "203.0.113.50", "admin", "StrongPass!2026", true); err != nil {
		t.Fatalf("expected unlocked IP to authenticate, got %v", err)
	}
}
