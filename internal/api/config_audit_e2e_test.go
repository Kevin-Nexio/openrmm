package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/models"
)

// CI-only PostgreSQL; the real authenticated router. A configuration change is
// read back the way the console's Audit log reads it (GET /api/audit and its
// facets), a restricted technician's change is recorded under that
// technician, and a change the server refuses records nothing.
func TestConfigurationAuditE2E(t *testing.T) {
	f := newUsersFixture(t)
	ctx := context.Background()
	suffix := uuid.NewString()[:8]

	doAs := func(token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		saved := f.token
		f.token = token
		defer func() { f.token = saved }()
		return f.do(method, path, body)
	}
	as := func(token, method, path, body string, want int) map[string]any {
		t.Helper()
		rec := doAs(token, method, path, body)
		if rec.Code != want {
			t.Fatalf("%s %s = %d, want %d, body=%s", method, path, rec.Code, want, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		return as(f.token, method, path, body, want)
	}
	type entry struct {
		Actor, Action, Target string
		Detail                map[string]any
	}
	trail := func(action, target string) []entry {
		t.Helper()
		q := url.Values{"action": {action}, "limit": {"200"}}
		if target != "" {
			q.Set("target", target)
		}
		rec := f.do(http.MethodGet, "/api/audit?"+q.Encode(), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/audit = %d, body=%s", rec.Code, rec.Body.String())
		}
		var out struct {
			Entries []entry `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		var matching []entry
		for _, e := range out.Entries {
			if e.Action == action {
				matching = append(matching, e)
			}
		}
		return matching
	}
	named := func(entries []entry, name string) []entry {
		var out []entry
		for _, e := range entries {
			if e.Detail["name"] == name {
				out = append(out, e)
			}
		}
		return out
	}

	// Read back through the Audit log's own endpoints.
	client := call(http.MethodPost, "/api/clients", `{"name":"E2E `+suffix+`"}`, http.StatusCreated)
	clientID := client["id"].(string)
	got := trail("client.create", clientID)
	if len(got) != 1 || got[0].Actor != f.admin.ID || got[0].Target != clientID || got[0].Detail["name"] != "E2E "+suffix {
		t.Fatalf("GET /api/audit client.create = %+v", got)
	}
	site := call(http.MethodPost, "/api/sites", `{"client_id":"`+clientID+`","name":"Site `+suffix+`"}`, http.StatusCreated)
	siteID := site["id"].(string)
	// The Action filter offers families ("client", not "client.create").
	var facets struct {
		Actions []string `json:"actions"`
	}
	rec := f.do(http.MethodGet, "/api/audit/facets", "")
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &facets) != nil {
		t.Fatalf("GET /api/audit/facets = %d, body=%s", rec.Code, rec.Body.String())
	}
	for _, family := range []string{"client", "site"} {
		if !slices.Contains(facets.Actions, family) {
			t.Errorf("the Action filter does not offer %s: %v", family, facets.Actions)
		}
	}

	// A restricted technician's change is recorded under that technician. The
	// built-in technician role cannot edit checks, so this one has a role that
	// can.
	checksEditor := "checks-editor-" + suffix
	if _, err := f.store.CreateRole(ctx, &models.Role{Key: checksEditor, Name: "Checks editor " + suffix,
		Permissions: []string{models.PermDevicesView, models.PermChecksView, models.PermChecksManage}}); err != nil {
		t.Fatal(err)
	}
	tech, err := f.store.CreateUserWithScopes(ctx, "tech-"+suffix, "hash", checksEditor,
		[]models.UserScope{{ScopeType: models.ScopeClient, ScopeID: clientID}})
	if err != nil {
		t.Fatal(err)
	}
	techToken := auth.NewToken()
	if err := f.store.CreateSession(ctx, tech.ID, auth.Hash(techToken), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	agent, err := f.store.CreateAgent(ctx, "E2E-"+suffix, "windows", "amd64", "0.14.0", "tok-e2e-"+suffix, &siteID, nil)
	if err != nil {
		t.Fatal(err)
	}
	checkName := "Spooler " + suffix
	check := as(techToken, http.MethodPost, "/api/checks",
		`{"type":"winservice","name":"`+checkName+`","agent_id":"`+agent.ID+`","config":{"service":"Spooler"},"interval_sec":60,"enabled":true}`, http.StatusCreated)
	checkID := check["id"].(string)
	got = trail("check.create", checkID)
	if len(got) != 1 || got[0].Actor != tech.ID || got[0].Detail["agent_id"] != agent.ID {
		t.Fatalf("technician's check.create = %+v, want actor %s", got, tech.ID)
	}

	// Refused changes record nothing.
	refusedFor := func(rec *httptest.ResponseRecorder, reason string) {
		t.Helper()
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), reason) {
			t.Fatalf("got %d %s, want 400 for %s", rec.Code, rec.Body.String(), reason)
		}
	}
	refused := "Refused " + suffix
	refusedFor(f.do(http.MethodPost, "/api/checks",
		`{"type":"ping","name":"`+refused+`","agent_id":"`+agent.ID+`","config":{"host":"10.0.0.1"},"interval_sec":10,"enabled":true}`), "interval")
	if n := len(named(trail("check.create", ""), refused)); n != 0 {
		t.Errorf("a check refused for its interval wrote %d check.create entries", n)
	}
	refusedFor(f.do(http.MethodPut, "/api/checks/"+checkID,
		`{"type":"winservice","name":"`+checkName+`","agent_id":"`+agent.ID+`","config":{"service":"Spooler"},"interval_sec":10,"enabled":true}`), "interval")
	if n := len(trail("check.update", checkID)); n != 0 {
		t.Errorf("a refused check edit wrote %d check.update entries", n)
	}
	rec = f.do(http.MethodPost, "/api/tasks",
		`{"name":"`+refused+`","shell":"powershell","script":"Restart-Service Spooler","schedule_kind":"on_check_failure","trigger_check_ids":["`+uuid.NewString()+`"],"timeout_sec":300,"enabled":true}`)
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatalf("a task for an unknown check = %d, want a 4xx, body=%s", rec.Code, rec.Body.String())
	}
	if n := len(named(trail("task.create", ""), refused)); n != 0 {
		t.Errorf("a refused check-failure task wrote %d task.create entries", n)
	}
	// The technician cannot delete outside the scope, and that records nothing.
	other := call(http.MethodPost, "/api/clients", `{"name":"Other `+suffix+`"}`, http.StatusCreated)
	otherID := other["id"].(string)
	rec = doAs(techToken, http.MethodDelete, "/api/clients/"+otherID, "")
	if rec.Code < 400 || rec.Code >= 500 {
		t.Fatalf("a technician deleting another client = %d, want a 4xx", rec.Code)
	}
	if n := len(trail("client.delete", otherID)); n != 0 {
		t.Errorf("a refused client delete wrote %d entries", n)
	}
}
