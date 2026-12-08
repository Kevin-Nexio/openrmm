package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/ai"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
)

// CI-only PostgreSQL test through the real router. devices.macos_name is
// refused unless it is a known choice, read back by GET /api/config, applied
// to a registering Mac, and switching it renames every Mac at once.
func TestMacOSDeviceNameE2E(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	st := newTestStore(t, url)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	h := hub.New()
	cfg := &config.Config{APIRateLimit: 100000, SettingsEncryptionKey: "synthetic-macos-name-key"}
	chat := ai.NewEngine(ai.NewClient("", "", ""), st, nil, nil, cfg)
	srv := New(cfg, st, h, jobs.New(st, h).WithSettings(cfg), remote.NewManager(st, h, "", "", "", false, false), remote.NewRelay(), chat, nil, nil)
	handler := srv.Router()
	u, err := st.CreateUserWithScopes(ctx, "admin-"+uuid.NewString(), "hash", models.RoleAdmin, nil)
	must(err)
	token := auth.NewToken()
	must(st.CreateSession(ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)))
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		req.RemoteAddr = "198.51.100.43:1234"
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	macosName := func() string {
		t.Helper()
		rec := call("GET", "/api/config", nil)
		var out struct {
			Devices struct {
				MacOSName string `json:"macos_name"`
			} `json:"devices"`
		}
		must(json.Unmarshal(rec.Body.Bytes(), &out))
		return out.Devices.MacOSName
	}

	if got := macosName(); got != models.MacOSNameHostname {
		t.Fatalf("default devices.macos_name = %q, want %q", got, models.MacOSNameHostname)
	}
	if rec := call("PUT", "/api/config", map[string]any{"devices": map[string]any{"macos_name": "local_hostname"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT an unknown devices.macos_name = %d, want 400", rec.Code)
	}

	// A Mac registers under the default: shown by its reported hostname.
	suffix := uuid.NewString()[:8]
	network, computer := "imac-"+suffix+".localdomain", "Front Desk iMac "+suffix
	mac, err := st.CreateAgent(ctx, network, "darwin", "arm64", "0.14.0", "hash-"+uuid.NewString(), nil, nil)
	must(err)
	reg := &protocol.RegisterReq{AgentID: mac.ID, Hostname: network, ComputerName: computer + "\x07", OS: "darwin", Arch: "arm64", Version: "0.14.0"}
	names := srv.agentNames(ctx, reg)
	if names.Shown != network || names.Reported != network || names.ComputerName != computer {
		t.Fatalf("names under the default = %+v, want shown %q and a cleaned Computer Name %q", names, network, computer)
	}
	must(st.RefreshAgentInfo(ctx, mac.ID, names, "darwin", "arm64", "0.14.0"))
	// A Windows agent's Computer Name field is not kept.
	if win := srv.agentNames(ctx, &protocol.RegisterReq{Hostname: "WIN-" + suffix, ComputerName: "spoof", OS: "windows"}); win.ComputerName != "" || win.Shown != "WIN-"+suffix {
		t.Fatalf("Windows names = %+v, want the hostname only", win)
	}

	// Switching renames the Mac now, and a later registration keeps it.
	if rec := call("PUT", "/api/config", map[string]any{"devices": map[string]any{"macos_name": "computer_name"}}); rec.Code != http.StatusOK {
		t.Fatalf("PUT devices.macos_name=computer_name = %d: %s", rec.Code, rec.Body.String())
	}
	if got := macosName(); got != models.MacOSNameComputerName {
		t.Fatalf("devices.macos_name after saving = %q", got)
	}
	a, err := st.GetAgent(ctx, mac.ID)
	must(err)
	if a.Hostname != computer {
		t.Fatalf("Mac after switching is shown as %q, want %q", a.Hostname, computer)
	}
	// A rename that did not happen (simulated by putting the Mac back to its
	// hostname behind the setting's back) is repaired by saving the same
	// value again: the option is applied whenever a save carries it.
	if _, err := st.ApplyMacOSNameSource(ctx, models.MacOSNameHostname); err != nil {
		t.Fatal(err)
	}
	if rec := call("PUT", "/api/config", map[string]any{"devices": map[string]any{"macos_name": "computer_name"}}); rec.Code != http.StatusOK {
		t.Fatalf("PUT the same devices.macos_name again = %d: %s", rec.Code, rec.Body.String())
	}
	if a, err := st.GetAgent(ctx, mac.ID); err != nil || a.Hostname != computer {
		t.Fatalf("Mac after saving the same option again = (%v, %v), want shown as %q", a, err, computer)
	}
	if names := srv.agentNames(ctx, reg); names.Shown != computer {
		t.Fatalf("a registration after switching shows %q, want %q", names.Shown, computer)
	}
	entries, _, err := st.ListAudit(ctx, store.AuditFilter{Action: "config.update", Limit: 5})
	must(err)
	// The save that switched the option names it; saving the same value again
	// changes nothing to record.
	named := false
	for _, e := range entries {
		named = named || strings.Contains(string(e.Detail), "devices.macos_name")
	}
	if !named {
		t.Fatalf("config.update audit = %+v, want the switch to name devices.macos_name", entries)
	}
}
