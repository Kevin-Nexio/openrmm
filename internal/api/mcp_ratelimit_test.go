package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/models"
)

func TestMCPRateLimitDefaultsAndOverrides(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	if got := s.mcpTokenRateLimit(); got != defaultMCPTokenRateLimit {
		t.Fatalf("token limit default = %d, want %d", got, defaultMCPTokenRateLimit)
	}
	if got := s.mcpIPRateLimit(); got != defaultMCPIPRateLimit {
		t.Fatalf("ip limit default = %d, want %d", got, defaultMCPIPRateLimit)
	}
	s = &Server{cfg: &config.Config{MCPRateLimit: 7, MCPIPRateLimit: 9}}
	if s.mcpTokenRateLimit() != 7 || s.mcpIPRateLimit() != 9 {
		t.Fatalf("overrides not honoured: token=%d ip=%d", s.mcpTokenRateLimit(), s.mcpIPRateLimit())
	}
}

// Consumers behind one gateway share a source address. Their budgets must be
// separate: exhausting one token's budget must not 429 another token.
func TestMCPTokenBudgetIsPerTokenNotPerAddress(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	h := s.rateLimitByKey(2, s.mcpTokenKey)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	call := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "203.0.113.10:4000" // the gateway: same address for everyone
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 2; i++ {
		if c := call("token-a"); c != http.StatusOK {
			t.Fatalf("token-a request %d = %d, want 200", i+1, c)
		}
	}
	if c := call("token-a"); c != http.StatusTooManyRequests {
		t.Fatalf("token-a over budget = %d, want 429", c)
	}
	if c := call("token-b"); c != http.StatusOK {
		t.Fatalf("token-b from the same address = %d, want 200 (budget must be per token)", c)
	}
}

// The token budget's key is the token's hash, never the token itself: the
// limiter keeps its keys in memory. With no bearer header the key is the
// address, which only happens in front of auth.
func TestMCPTokenKeyHashesTheBearerToken(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.RemoteAddr = "198.51.100.7:5000"
	req.Header.Set("Authorization", "Bearer raw-secret-token")
	key, err := s.mcpTokenKey(req)
	if err != nil {
		t.Fatal(err)
	}
	if key != "mcp-token:"+auth.Hash("raw-secret-token") || strings.Contains(key, "raw-secret-token") {
		t.Fatalf("token key = %q, want the token's hash only", key)
	}
	req.Header.Del("Authorization")
	if key, _ := s.mcpTokenKey(req); key != "mcp-ip:198.51.100.7" {
		t.Fatalf("key without a bearer token = %q, want the source address", key)
	}
}

// mcpCall sends one request to /mcp through the server's real router, from the
// gateway's address.
func mcpCall(h http.Handler, token string) int {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	req.RemoteAddr = "203.0.113.10:4000"
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// The per-address net sits in front of auth: once an address is over it, the
// server answers 429 without looking at the token.
func TestMCPAddressNetAnswersBeforeAuth(t *testing.T) {
	h := (&Server{cfg: &config.Config{MCPIPRateLimit: 2, MCPRateLimit: 100}}).Router()
	for i := 0; i < 2; i++ {
		if c := mcpCall(h, ""); c != http.StatusUnauthorized {
			t.Fatalf("request %d without a token = %d, want 401", i+1, c)
		}
	}
	if c := mcpCall(h, ""); c != http.StatusTooManyRequests {
		t.Fatalf("request over the address net = %d, want 429 before auth", c)
	}
}

// The token budget sits after auth: requests that fail auth never reach it, so
// they cannot spend a consumer's budget, and the consumer still gets all of it.
func TestMCPTokenBudgetAppliesAfterAuth(t *testing.T) {
	admin := strings.Repeat("a", 32)
	h := (&Server{cfg: &config.Config{AdminToken: admin, MCPIPRateLimit: 100, MCPRateLimit: 2}}).Router()
	for i := 0; i < 5; i++ {
		if c := mcpCall(h, ""); c != http.StatusUnauthorized {
			t.Fatalf("request %d without a token = %d, want 401", i+1, c)
		}
	}
	for i := 0; i < 2; i++ {
		if c := mcpCall(h, admin); c == http.StatusUnauthorized || c == http.StatusTooManyRequests {
			t.Fatalf("authenticated request %d = %d, want it inside the budget", i+1, c)
		}
	}
	if c := mcpCall(h, admin); c != http.StatusTooManyRequests {
		t.Fatalf("authenticated request over the token budget = %d, want 429", c)
	}
	if c := mcpCall(h, ""); c != http.StatusUnauthorized {
		t.Fatalf("request without a token after the budget ran out = %d, want 401", c)
	}
}

// Unknown tokens fail auth with 401 and never spend a real consumer's budget,
// even from the consumer's own address.
func TestMCPUnknownTokensDoNotSpendAConsumerBudgetIntegration(t *testing.T) {
	databaseURL := os.Getenv("RMM_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	st := newTestStore(t, databaseURL)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	token := auth.NewToken()
	if _, err := st.CreateAPIToken(ctx, auth.Hash(token), "mcp-gateway", models.RoleTech, nil, nil); err != nil {
		t.Fatal(err)
	}
	h := (&Server{cfg: &config.Config{MCPIPRateLimit: 100, MCPRateLimit: 2}, store: st}).Router()
	for i := 0; i < 5; i++ {
		if c := mcpCall(h, auth.NewToken()); c != http.StatusUnauthorized {
			t.Fatalf("unknown token %d = %d, want 401", i+1, c)
		}
	}
	for i := 0; i < 2; i++ {
		if c := mcpCall(h, token); c == http.StatusUnauthorized || c == http.StatusTooManyRequests {
			t.Fatalf("consumer request %d = %d, want it inside the budget", i+1, c)
		}
	}
	if c := mcpCall(h, token); c != http.StatusTooManyRequests {
		t.Fatalf("consumer request over the budget = %d, want 429", c)
	}
}
