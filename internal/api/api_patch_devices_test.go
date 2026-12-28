package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
)

// A Windows feature update is approved for one client: the console lists whom
// a decision reaches, the decision stays inside that client, and the audit log
// says whom it was for. A restricted user sees and decides within its own
// scopes only.
func TestPatchDecisionForOneClientIntegration(t *testing.T) {
	f := newPolicyAPIFixture(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	kb := "KB" + uuid.NewString()[:8]
	type place struct {
		client *models.Client
		site   *models.Site
		agent  *models.Agent
	}
	add := func(name string) place {
		client, err := f.store.CreateClient(ctx, name+"-"+uuid.NewString()[:8])
		must(err)
		site, err := f.store.CreateSite(ctx, client.ID, "Main")
		must(err)
		agent, err := f.store.CreateAgent(ctx, name+"-"+uuid.NewString()[:8], "windows", "amd64", "0.15.0", "tok-"+uuid.NewString(), &site.ID, nil)
		must(err)
		must(f.store.UpsertPatchReport(ctx, agent.ID, &protocol.PatchReportMsg{OS: "windows", Patches: []protocol.PatchItem{
			{Identifier: kb, Title: "Windows 11, version 25H2", Classification: protocol.PatchUpgrade},
		}}))
		return place{client, site, agent}
	}
	here, there := add("here"), add("there")
	rows, err := f.store.ListAgentPatches(ctx, here.agent.ID)
	must(err)
	if len(rows) != 1 {
		t.Fatalf("patches = %+v", rows)
	}
	target := "/api/patches/" + rows[0].PatchID

	as := func(scopes ...models.UserScope) func(method, target, body string) *httptest.ResponseRecorder {
		u, err := f.store.CreateUserWithScopes(ctx, "patch-tech-"+uuid.NewString(), "hash", models.RoleTech, scopes)
		must(err)
		token := auth.NewToken()
		must(f.store.CreateSession(ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)))
		return func(method, target, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			f.handler.ServeHTTP(rec, req)
			return rec
		}
	}
	type listing struct {
		Devices     []store.PatchDeviceRow `json:"devices"`
		Decisions   []store.PatchDecision  `json:"decisions"`
		DecideFleet bool                   `json:"decide_fleet"`
	}
	list := func(do func(string, string, string) *httptest.ResponseRecorder) listing {
		t.Helper()
		rec := do(http.MethodGet, target+"/devices", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("devices: %d %s", rec.Code, rec.Body)
		}
		var out listing
		must(json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	all := list(f.do)
	if !all.DecideFleet || len(all.Devices) != 2 {
		t.Fatalf("an administrator sees %+v", all)
	}
	for _, d := range all.Devices {
		want := here
		if d.AgentID == there.agent.ID {
			want = there
		}
		if d.AgentID != want.agent.ID || d.Hostname != want.agent.Hostname || d.ClientID != want.client.ID || d.Client != want.client.Name ||
			d.SiteID != want.site.ID || d.Site != "Main" || d.GroupID != "" || d.Status != models.PatchStatusMissing || d.Declined || !d.DecideClient || !d.DecideSite || d.DecideGroup {
			t.Errorf("device = %+v", d)
		}
	}

	rec := f.do(http.MethodPost, target+"/approve", `{"scope_type":"client","scope_id":"`+here.client.ID+`","decision":"approve"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"devices":1`) {
		t.Fatalf("approve for one client: %d %s", rec.Code, rec.Body)
	}
	for _, d := range list(f.do).Devices {
		want := models.PatchStatusMissing
		if d.AgentID == here.agent.ID {
			want = models.PatchStatusApproved
		}
		if d.Status != want {
			t.Errorf("%s is %s, want %s", d.Hostname, d.Status, want)
		}
	}
	if got := list(f.do).Decisions; !slices.Equal(got, []store.PatchDecision{{ScopeType: "client", ScopeID: here.client.ID, Name: here.client.Name, Decision: "approve"}}) {
		t.Errorf("decisions = %+v", got)
	}
	entry := f.audit("patch.approve")
	var detail struct {
		Scope, Name string
		Devices     int
	}
	if entry == nil {
		t.Fatal("the approval was not audited")
	}
	must(json.Unmarshal(entry.Detail, &detail))
	if detail.Scope != "client" || detail.Name != here.client.Name || detail.Devices != 1 {
		t.Errorf("audit detail = %s", entry.Detail)
	}

	// Restricted to one site: its device alone, and no decision for the client.
	siteUser := as(models.UserScope{ScopeType: models.ScopeSite, ScopeID: there.site.ID})
	mine := list(siteUser)
	if mine.DecideFleet || len(mine.Devices) != 1 || mine.Devices[0].AgentID != there.agent.ID || mine.Devices[0].DecideClient || !mine.Devices[0].DecideSite {
		t.Fatalf("a site user sees %+v", mine)
	}
	if mine.Decisions == nil || len(mine.Decisions) != 0 {
		t.Fatalf("a site user sees the decision for another client: %+v", mine.Decisions)
	}
	for _, body := range []string{
		`{"scope_type":"","scope_id":"","decision":"approve"}`,
		`{"scope_type":"client","scope_id":"` + there.client.ID + `","decision":"approve"}`,
		`{"scope_type":"site","scope_id":"` + here.site.ID + `","decision":"decline"}`,
	} {
		if rec := siteUser(http.MethodPost, target+"/approve", body); rec.Code != http.StatusForbidden {
			t.Errorf("a site user sent %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := siteUser(http.MethodPost, target+"/approve", `{"scope_type":"site","scope_id":"`+there.site.ID+`","decision":"approve"}`); rec.Code != http.StatusOK {
		t.Errorf("a site user approves for its site: %d %s", rec.Code, rec.Body)
	}

	// Restricted to the client: it may decide for the client and its sites.
	clientUser := as(models.UserScope{ScopeType: models.ScopeClient, ScopeID: here.client.ID})
	mine = list(clientUser)
	if mine.DecideFleet || len(mine.Devices) != 1 || mine.Devices[0].AgentID != here.agent.ID || !mine.Devices[0].DecideClient || !mine.Devices[0].DecideSite {
		t.Fatalf("a client user sees %+v", mine)
	}

	// Someone who sees none of its devices does not see the patch.
	empty, err := f.store.CreateClient(ctx, "elsewhere-"+uuid.NewString()[:8])
	must(err)
	outsider := as(models.UserScope{ScopeType: models.ScopeClient, ScopeID: empty.ID})
	if rec := outsider(http.MethodGet, target+"/devices", ""); rec.Code != http.StatusForbidden {
		t.Errorf("an outsider lists the devices: %d %s", rec.Code, rec.Body)
	}

	// Restricted to a department: it decides for the department and its devices,
	// and can leave out only a device of the department.
	department, err := f.store.CreateGroup(ctx, "Finance", &here.site.ID)
	must(err)
	must(f.store.SetAgentGroup(ctx, here.agent.ID, &department.ID))
	departmentUser := as(models.UserScope{ScopeType: models.ScopeGroup, ScopeID: department.ID})
	mine = list(departmentUser)
	if len(mine.Devices) != 1 {
		t.Fatalf("a department user sees %+v", mine)
	}
	if d := mine.Devices[0]; d.GroupID != department.ID || d.Group != "Finance" || !d.DecideGroup || d.DecideSite || d.DecideClient {
		t.Fatalf("a department user sees %+v", d)
	}
	if rec := departmentUser(http.MethodPost, target+"/approve", `{"scope_type":"site","scope_id":"`+here.site.ID+`","decision":"approve"}`); rec.Code != http.StatusForbidden {
		t.Errorf("a department user approves for the site: %d %s", rec.Code, rec.Body)
	}
	except := func(agentID string) string {
		return `{"scope_type":"group","scope_id":"` + department.ID + `","decision":"approve","except_agent_ids":["` + agentID + `"]}`
	}
	if rec := departmentUser(http.MethodPost, target+"/approve", except(there.agent.ID)); rec.Code != http.StatusBadRequest {
		t.Errorf("a department user leaves out a device of another client: %d %s", rec.Code, rec.Body)
	}
	if rec := departmentUser(http.MethodPost, target+"/approve", except(here.agent.ID)); rec.Code != http.StatusOK {
		t.Errorf("a department user leaves out its device: %d %s", rec.Code, rec.Body)
	}
	for _, d := range list(f.do).Devices {
		if want := d.AgentID == here.agent.ID; d.Declined != want {
			t.Errorf("%s declined by itself = %v, want %v", d.Hostname, d.Declined, want)
		}
	}
}

// A new version of Windows or macOS is approved for the whole fleet only when
// the request says so: a console page opened before the server was updated
// sends the approval with one click. Other updates, and declining, do not ask.
func TestFleetApprovalOfAnOSVersionIsConfirmedIntegration(t *testing.T) {
	f := newPolicyAPIFixture(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	client, err := f.store.CreateClient(ctx, "os-version-"+uuid.NewString()[:8])
	must(err)
	site, err := f.store.CreateSite(ctx, client.ID, "Main")
	must(err)
	suffix := uuid.NewString()[:8]
	report := func(os string, items ...protocol.PatchItem) *models.Agent {
		agent, err := f.store.CreateAgent(ctx, os+"-"+uuid.NewString()[:8], os, "amd64", "0.15.0", "tok-"+uuid.NewString(), &site.ID, nil)
		must(err)
		must(f.store.UpsertPatchReport(ctx, agent.ID, &protocol.PatchReportMsg{OS: os, Patches: items}))
		return agent
	}
	upgrade, fix := "KB-upgrade-"+suffix, "KB-fix-"+suffix
	macos, safari := "macOS Tahoe 26.7.5-"+suffix, "Safari26.7-"+suffix
	windows := report("windows",
		protocol.PatchItem{Identifier: upgrade, Title: "Windows 11, version 26H2", Classification: protocol.PatchUpgrade},
		protocol.PatchItem{Identifier: fix, Title: "Cumulative Update", Classification: protocol.PatchSecurity})
	spare := report("windows", protocol.PatchItem{Identifier: fix, Title: "Cumulative Update", Classification: protocol.PatchSecurity})
	mac := report("darwin",
		protocol.PatchItem{Identifier: macos, Title: "macOS Tahoe 26.7.5", Classification: protocol.PatchOther},
		protocol.PatchItem{Identifier: safari, Title: "Safari", Classification: protocol.PatchOther})

	rec := f.do(http.MethodGet, "/api/patches", "")
	var catalog struct {
		Patches []store.PatchCatalogRow `json:"patches"`
	}
	must(json.Unmarshal(rec.Body.Bytes(), &catalog))
	target := map[string]string{}
	for _, p := range catalog.Patches {
		for identifier, osVersion := range map[string]bool{upgrade: true, fix: false, macos: true, safari: false} {
			if p.Identifier == identifier {
				target[identifier] = "/api/patches/" + p.ID + "/approve"
				if p.OSVersion != osVersion {
					t.Errorf("%s: os_version = %v", identifier, p.OSVersion)
				}
			}
		}
	}
	if len(target) != 4 {
		t.Fatalf("the catalog lists %v", target)
	}
	status := func(agent *models.Agent, identifier string) string {
		t.Helper()
		rows, err := f.store.ListAgentPatches(ctx, agent.ID)
		must(err)
		for _, r := range rows {
			if r.Identifier == identifier {
				return r.Status
			}
		}
		t.Fatalf("%s is not reported", identifier)
		return ""
	}

	for identifier, agent := range map[string]*models.Agent{upgrade: windows, macos: mac} {
		rec := f.do(http.MethodPost, target[identifier], `{"scope_type":"","scope_id":"","decision":"approve"}`)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "fleet_confirmation_required") {
			t.Errorf("%s for the fleet without the confirmation: %d %s", identifier, rec.Code, rec.Body)
		}
		if got := status(agent, identifier); got != models.PatchStatusMissing {
			t.Errorf("%s is %s after a refused approval", identifier, got)
		}
		for _, body := range []string{
			`{"decision":"decline"}`,
			`{"decision":"approve","confirm_fleet":true}`,
			`{"scope_type":"client","scope_id":"` + client.ID + `","decision":"approve"}`,
		} {
			if rec := f.do(http.MethodPost, target[identifier], body); rec.Code != http.StatusOK {
				t.Errorf("%s with %s: %d %s", identifier, body, rec.Code, rec.Body)
			}
		}
	}
	if rec := f.do(http.MethodPost, target[safari], `{"decision":"approve"}`); rec.Code != http.StatusOK {
		t.Errorf("Safari for the fleet: %d %s", rec.Code, rec.Body)
	}

	// An ordinary update for every device but one, and the audit log names it.
	rec = f.do(http.MethodPost, target[fix], `{"decision":"approve","except_agent_ids":["`+spare.ID+`"]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"devices":1`) {
		t.Fatalf("approve without one device: %d %s", rec.Code, rec.Body)
	}
	if a, b := status(windows, fix), status(spare, fix); a != models.PatchStatusApproved || b != models.PatchStatusExcluded {
		t.Errorf("approved device is %s, the one left out is %s", a, b)
	}
	entry := f.audit("patch.approve")
	if entry == nil || !strings.Contains(string(entry.Detail), spare.Hostname) || strings.Contains(string(entry.Detail), windows.Hostname) {
		t.Errorf("audit entry = %+v", entry)
	}
	for _, body := range []string{
		`{"decision":"decline","except_agent_ids":["` + spare.ID + `"]}`,
		`{"scope_type":"agent","scope_id":"` + spare.ID + `","decision":"approve","except_agent_ids":["` + spare.ID + `"]}`,
		`{"decision":"approve","except_agent_ids":["` + uuid.NewString() + `"]}`,
		`{"decision":"approve","except_agent_ids":["PC-1"]}`,
		// A request that cannot be read in full decides nothing: acting on the
		// rest would approve the update on the devices meant to be left out.
		`{"decision":"approve","except_agent_ids":"` + spare.ID + `"}`,
		`{"decision":"decline","scope_type":7}`,
		`{"decision":"refuse"}`,
		`{"decision":"approve"`,
		``,
	} {
		if rec := f.do(http.MethodPost, target[fix], body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
}

func TestCheckPatchExceptions(t *testing.T) {
	id := uuid.NewString()
	many := make([]string, maxPatchExceptions+1)
	for i := range many {
		many[i] = id
	}
	for _, c := range []struct {
		name, decision, scope string
		except                []string
		ok                    bool
	}{
		{"none", "decline", "", nil, true},
		{"fleet", "approve", "", []string{id}, true},
		{"department", "approve", models.ScopeGroup, []string{id}, true},
		{"as many as allowed", "approve", "", many[1:], true},
		{"too many", "approve", "", many, false},
		{"decline", "decline", "", []string{id}, false},
		{"one device", "approve", models.ScopeAgent, []string{id}, false},
		{"not an id", "approve", "", []string{id, "PC-1"}, false},
	} {
		if msg := checkPatchExceptions(c.decision, c.scope, c.except); (msg == "") != c.ok {
			t.Errorf("%s: %q", c.name, msg)
		}
	}
}
