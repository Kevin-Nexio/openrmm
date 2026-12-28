package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/p1ngu/rmm/internal/config"
)

// The requests of a whole office share one address. Signing out must reach the
// server also when they have used up the general limit.
func TestLogoutHasItsOwnRateLimit(t *testing.T) {
	router := (&Server{cfg: &config.Config{APIRateLimit: 1}}).Router()
	status := func(method, path string) int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Code
	}
	if got := status(http.MethodGet, "/api/me"); got != http.StatusUnauthorized {
		t.Fatalf("first request = %d, want 401", got)
	}
	if got := status(http.MethodGet, "/api/me"); got != http.StatusTooManyRequests {
		t.Fatalf("second request = %d, want 429", got)
	}
	for i := range logoutRateLimit {
		if got := status(http.MethodPost, "/api/auth/logout"); got != http.StatusUnauthorized {
			t.Fatalf("sign-out %d without a token = %d, want 401", i+1, got)
		}
	}
	if got := status(http.MethodPost, "/api/auth/logout"); got != http.StatusTooManyRequests {
		t.Fatalf("sign-out over its own limit = %d, want 429", got)
	}
}
