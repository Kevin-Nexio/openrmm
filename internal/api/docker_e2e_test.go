package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/ai"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
)

// Monitoring is off until an administrator turns it on. While it is off
// nothing is asked of an agent and nothing it sends is kept; turning it off
// deletes what was collected.
func TestDockerMonitoringSettingE2E(t *testing.T) {
	f := newBulkFixture(t)
	cfg := &config.Config{APIRateLimit: 10000, SettingsEncryptionKey: "synthetic-docker-test-key"}
	h := hub.New()
	s := New(cfg, f.st, h, nil, remote.NewManager(f.st, h, "", "", "", false, false), remote.NewRelay(),
		ai.NewEngine(ai.NewClient("", "", ""), f.st, nil, nil, cfg), nil, nil)
	f.handler = s.Router()
	ch := h.Add(f.a1, nil)
	told := func() []bool {
		t.Helper()
		out := []bool{}
		for len(ch) > 0 {
			var env protocol.Envelope
			var m protocol.DockerConfigMsg
			if json.Unmarshal(<-ch, &env) != nil || env.Type != protocol.MsgDockerConfig || json.Unmarshal(env.Data, &m) != nil {
				t.Fatalf("unexpected frame %+v", env)
			}
			out = append(out, m.Enabled)
		}
		return out
	}
	report := func() {
		t.Helper()
		data, _ := json.Marshal(protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: []protocol.DockerContainer{{ID: strings.Repeat("a", 64), Name: "web", Image: "web:1", State: "running", Health: "none"}}})
		frame, _ := json.Marshal(protocol.Envelope{Type: protocol.MsgDockerSnapshot, Data: data})
		s.handleAgentFrame(f.ctx, f.a1, ch, frame)
	}
	stored := func() int {
		t.Helper()
		d, err := f.st.DockerInventory(f.ctx, f.a1)
		if err != nil {
			t.Fatal(err)
		}
		return len(d.Containers)
	}
	config := func(token, method string, body any, status int) bool {
		t.Helper()
		r := f.do(token, method, "/api/config", body)
		if r.Code != status {
			t.Fatalf("%s config = %d %s", method, r.Code, r.Body.String())
		}
		var out struct {
			Devices map[string]any `json:"devices"`
		}
		_ = json.Unmarshal(r.Body.Bytes(), &out)
		on, _ := out.Devices["docker_monitoring"].(bool)
		return on
	}
	set := func(on bool) map[string]any {
		return map[string]any{"devices": map[string]any{"docker_monitoring": on}}
	}

	if config(f.tech, http.MethodGet, nil, http.StatusOK) {
		t.Fatal("on without anyone turning it on")
	}
	s.sendDockerConfig(f.ctx, f.a1)
	if got := told(); len(got) != 0 {
		t.Fatalf("an agent was asked while off: %v", got)
	}
	report()
	if stored() != 0 || h.SupportsDocker(f.a1) || !reflect.DeepEqual(told(), []bool{false}) {
		t.Fatal("a report was kept while off, or its agent was not told to stop")
	}

	// Nor does saving something else write the switch: the value it read could
	// undo what another administrator has just chosen.
	config(f.admin, http.MethodPut, map[string]any{"devices": map[string]any{"macos_name": "hostname"}}, http.StatusOK)
	if _, err := f.st.GetAppSetting(f.ctx, store.DockerMonitoringSetting); !errors.Is(err, store.ErrNotFound) || len(told()) != 0 {
		t.Fatalf("an unrelated save wrote the switch: %v", err)
	}

	config(f.tech, http.MethodPut, set(true), http.StatusForbidden)
	config(f.scoped, http.MethodPut, set(true), http.StatusForbidden)
	if !config(f.admin, http.MethodPut, set(true), http.StatusOK) || !config(f.tech, http.MethodGet, nil, http.StatusOK) {
		t.Fatal("not turned on")
	}
	s.sendDockerConfig(f.ctx, f.a1)
	if got := told(); !reflect.DeepEqual(got, []bool{true, true}) {
		t.Fatalf("a connected and a connecting agent were told %v", got)
	}
	report()
	if stored() != 1 || !h.SupportsDocker(f.a1) || len(told()) != 0 {
		t.Fatal("a report was not kept while on")
	}
	// A save that does not mention it leaves it, and its data, alone.
	if !config(f.admin, http.MethodPut, map[string]any{"devices": map[string]any{"macos_name": "hostname"}}, http.StatusOK) || stored() != 1 || len(told()) != 0 {
		t.Fatal("an unrelated save touched Docker monitoring")
	}

	if config(f.admin, http.MethodPut, set(false), http.StatusOK) {
		t.Fatal("not turned off")
	}
	if stored() != 0 || h.SupportsDocker(f.a1) || !reflect.DeepEqual(told(), []bool{false}) {
		t.Fatal("turning it off left data, a capability or a collecting agent")
	}
	entries, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: "config.update"})
	if err != nil {
		t.Fatal(err)
	}
	changes := 0
	for _, e := range entries {
		if strings.Contains(string(e.Detail), "devices.docker_monitoring") {
			changes++
		}
	}
	if changes != 2 {
		t.Fatalf("%d changes in the audit log, want 2", changes)
	}

	// The administrator's browser leaves right after the switch is saved: the
	// data is still deleted and the agent still told.
	config(f.admin, http.MethodPut, set(true), http.StatusOK)
	report()
	told()
	if stored() != 1 {
		t.Fatal("a report was not kept after turning it on again")
	}
	body := strings.NewReader(`{"devices":{"macos_name":"hostname","docker_monitoring":false}}`)
	r := httptest.NewRequest(http.MethodPut, "/api/config", body).WithContext(leavingContext{f.ctx, f.st})
	r.Header.Set("Authorization", "Bearer "+f.admin)
	f.handler.ServeHTTP(httptest.NewRecorder(), r)
	if on, err := f.st.DockerMonitoringEnabled(f.ctx); err != nil || on {
		t.Fatalf("the switch was not saved: %v %v", on, err)
	}
	if stored() != 0 || h.SupportsDocker(f.a1) || !reflect.DeepEqual(told(), []bool{false}) {
		t.Fatal("an interrupted request left data, a capability or a collecting agent")
	}
}

// leavingContext is canceled from the moment Docker monitoring is saved as off.
type leavingContext struct {
	context.Context
	st *store.Store
}

func (c leavingContext) Err() error {
	if on, err := c.st.DockerMonitoringEnabled(c.Context); err == nil && !on {
		return context.Canceled
	}
	return c.Context.Err()
}

func (c leavingContext) Done() <-chan struct{} {
	if c.Err() == nil {
		return c.Context.Done()
	}
	done := make(chan struct{})
	close(done)
	return done
}

func TestDockerSnapshotScopedAPIAndConnectionLease(t *testing.T) {
	f := newBulkFixture(t)
	if err := f.st.UpsertAppSetting(f.ctx, store.DockerMonitoringSetting, "true", false); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: f.st, hub: hub.New()}
	old := s.hub.Add(f.a1, nil)
	other := s.hub.Add(f.b1, nil)
	report := func(id, name string, ch chan []byte) {
		t.Helper()
		data, _ := json.Marshal(protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: []protocol.DockerContainer{{ID: strings.Repeat("a", 64), Name: name, Image: "private/image:1", State: "running", Health: "healthy"}}})
		frame, _ := json.Marshal(protocol.Envelope{Type: protocol.MsgDockerSnapshot, Data: data})
		s.handleAgentFrame(f.ctx, id, ch, frame)
	}
	report(f.a1, "mine", old)
	report(f.b1, "other-tenant", other)
	if !s.hub.SupportsDocker(f.a1) {
		t.Fatal("valid report did not enable current capability")
	}
	get := func(token, path string, status int) []byte {
		t.Helper()
		r := f.do(token, http.MethodGet, path, nil)
		if r.Code != status {
			t.Fatalf("GET %s = %d %s", path, r.Code, r.Body.String())
		}
		return r.Body.Bytes()
	}
	raw := get(f.scoped, "/api/docker?limit=1", http.StatusOK)
	var fleet store.DockerFleet
	if err := json.Unmarshal(raw, &fleet); err != nil {
		t.Fatal(err)
	}
	if fleet.Total != 1 || len(fleet.Containers) != 1 || fleet.Containers[0].Name != "mine" || strings.Contains(string(raw), "other-tenant") {
		t.Fatalf("scope leak or incorrect total: %s", raw)
	}
	for _, h := range fleet.Hosts {
		if h.AgentID == f.b1 {
			t.Fatal("out-of-scope collection status leaked")
		}
	}
	get(f.scoped, "/api/devices/"+f.b1+"/docker", http.StatusForbidden)
	get(f.scoped, "/api/docker?agent_id="+f.b1, http.StatusForbidden)
	get(f.scoped, "/api/docker?scope=site&id="+f.siteB.ID, http.StatusForbidden)
	for _, query := range []string{"limit=201", "offset=-1", "health=green", "state=bad"} {
		get(f.admin, "/api/docker?"+query, http.StatusBadRequest)
	}
	get("", "/api/docker", http.StatusUnauthorized)
	current := s.hub.Add(f.a1, nil)
	report(f.a1, "displaced", old)
	got, _ := f.st.DockerInventory(f.ctx, f.a1)
	if got.Containers[0].Name != "mine" || s.hub.SupportsDocker(f.a1) {
		t.Fatal("old transport changed inventory/capability")
	}
	report(f.a1, "replacement", current)
	got, _ = f.st.DockerInventory(f.ctx, f.a1)
	if got.Containers[0].Name != "replacement" {
		t.Fatal("new lease failed")
	}
	if err := f.st.RevokeAgent(f.ctx, f.a1); err != nil {
		t.Fatal(err)
	}
	s.hub.Disconnect(f.a1)
	report(f.a1, "revoked", current)
	if s.hub.SupportsDocker(f.a1) {
		t.Fatal("revoked transport enabled capability")
	}
}

func TestDockerInventoryAndCheckPermissions(t *testing.T) {
	f := newBulkFixture(t)
	tokenFor := func(role string) string {
		t.Helper()
		u, err := f.st.CreateUser(f.ctx, "docker-"+uuid.NewString(), "hash", role)
		if err != nil {
			t.Fatal(err)
		}
		token := auth.NewToken()
		if err = f.st.CreateSession(f.ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	viewer := tokenFor(models.RoleReadOnly)
	if r := f.do(viewer, http.MethodGet, "/api/docker", nil); r.Code != http.StatusOK {
		t.Fatalf("viewer: %d %s", r.Code, r.Body.String())
	}
	body := map[string]any{"agent_id": f.a1, "type": "dockercontainer", "name": "Web", "config": map[string]string{"container": "web", "mode": "healthy"}}
	if r := f.do(viewer, http.MethodPost, "/api/checks", body); r.Code != http.StatusForbidden {
		t.Fatalf("viewer configured check: %d", r.Code)
	}
	if r := f.do(f.admin, http.MethodPost, "/api/checks", body); r.Code != http.StatusCreated {
		t.Fatalf("Docker check create: %d %s", r.Code, r.Body.String())
	}
	if _, err := f.st.CreateRole(f.ctx, &models.Role{Key: "docker_none", Name: "No device access", Permissions: []string{models.PermAuditView}}); err != nil {
		t.Fatal(err)
	}
	denied := tokenFor("docker_none")
	for _, path := range []string{"/api/docker", "/api/devices/" + f.a1 + "/docker"} {
		if r := f.do(denied, http.MethodGet, path, nil); r.Code != http.StatusForbidden {
			t.Fatalf("missing permission: %s %d", path, r.Code)
		}
	}
}
