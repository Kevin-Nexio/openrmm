package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

// What adds or removes an exception: a scope, or the agent_id form older
// clients send. Anything ambiguous, or that would be ignored, is refused.
func TestExclusionTargetScope(t *testing.T) {
	const id = "0b9d3a52-6a0e-4f3e-9a51-3f1c7d2e4a10"
	parse := func(body string) (models.ScopeRef, error) {
		var in exclusionTarget
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			t.Fatal(err)
		}
		return in.scope()
	}
	for body, want := range map[string]models.ScopeRef{
		`{"agent_id":"` + id + `"}`:                                          models.DeviceScope(id),
		`{"agent_id":" ` + strings.ToUpper(id) + ` "}`:                       models.DeviceScope(id),
		`{"scope_type":"agent","scope_id":"` + id + `"}`:                     models.DeviceScope(id),
		`{"scope_type":"client","scope_id":"` + id + `"}`:                    {ScopeType: models.ScopeClient, ScopeID: id},
		`{"scope_type":"site","scope_id":"{` + id + `}"}`:                    {ScopeType: models.ScopeSite, ScopeID: id},
		`{"scope_type":" group ","scope_id":"` + id + `","os":"","role":""}`: {ScopeType: models.ScopeGroup, ScopeID: id},
	} {
		if got, err := parse(body); err != nil || got != want {
			t.Errorf("%s = %+v %v, want %+v", body, got, err, want)
		}
	}
	for body, want := range map[string]string{
		`{}`:                        "required",
		`{"scope_type":"site"}`:     "required",
		`{"scope_id":"` + id + `"}`: "required",
		`{"agent_id":"` + id + `","scope_type":"site","scope_id":"` + id + `"}`: "not both",
		`{"scope_type":"global","scope_id":"` + models.GlobalScopeID + `"}`:     "client, site, group or agent",
		`{"scope_type":"tenant","scope_id":"` + id + `"}`:                       "client, site, group or agent",
		`{"scope_type":"site","scope_id":"HQ"}`:                                 "invalid site id",
		`{"agent_id":"PC-01"}`:                                                  "invalid agent id",
		`{"scope_type":"site","scope_id":"` + id + `","role":"server"}`:         "no os or role",
		`{"scope_type":"site","scope_id":"` + id + `","os":"windows"}`:          "no os or role",
	} {
		if got, err := parse(body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s = %+v %v, want an error with %q", body, got, err, want)
		}
	}
}

// scopeFleet is two clients, each with a site, a department and a device in
// it, and a policy and a patch policy that reach both.
type scopeFleet struct {
	client, site, group string
	device              *models.Agent
}

func newScopeFleet(t *testing.T, f *scriptFixture, prefix string) scopeFleet {
	t.Helper()
	ctx := context.Background()
	client, err := f.store.CreateClient(ctx, prefix+" client "+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	site, err := f.store.CreateSite(ctx, client.ID, prefix+" site")
	if err != nil {
		t.Fatal(err)
	}
	group, err := f.store.CreateGroup(ctx, prefix+" department", &site.ID)
	if err != nil {
		t.Fatal(err)
	}
	device, err := f.store.CreateAgent(ctx, prefix+"-"+uuid.NewString()[:6], "windows", "amd64", "0.11.0", "hash-"+uuid.NewString(), &site.ID, &group.ID)
	if err != nil {
		t.Fatal(err)
	}
	return scopeFleet{client: client.ID, site: site.ID, group: group.ID, device: device}
}

func (s scopeFleet) scopes() []models.ScopeRef {
	return []models.ScopeRef{{ScopeType: models.ScopeClient, ScopeID: s.client}, {ScopeType: models.ScopeSite, ScopeID: s.site},
		{ScopeType: models.ScopeGroup, ScopeID: s.group}, models.DeviceScope(s.device.ID)}
}

func exclusionsOf(t *testing.T, rec *httptest.ResponseRecorder) []models.PolicyExclusion {
	t.Helper()
	var out struct {
		Exclusions []models.PolicyExclusion `json:"exclusions"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("exceptions: %d %s", rec.Code, rec.Body.String())
	}
	return out.Exclusions
}

func jsonBody(v any) string { b, _ := json.Marshal(v); return string(b) }

// CI-only PostgreSQL: every scope is added, listed by name, reviewed and
// removed through the router, for both kinds of policy, and audited with the
// scope's name. The device form of the request keeps working.
func TestPolicyScopeExceptionsThroughTheAPIE2E(t *testing.T) {
	f := newScriptFixture(t)
	ctx := context.Background()
	fleet := newScopeFleet(t, f, "ACME")
	pol, err := f.store.CreatePolicy(ctx, "Everyone "+uuid.NewString()[:6], "", "")
	if err != nil {
		t.Fatal(err)
	}
	pp, err := f.store.CreatePatchPolicy(ctx, &models.PatchPolicy{Name: "Patches " + uuid.NewString()[:6], Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.AssignPolicy(ctx, pol.ID, models.ScopeAgent, fleet.device.ID); err != nil {
		t.Fatal(err)
	}
	reached := func() bool {
		t.Helper()
		ids, err := f.store.AgentIDsForPolicy(ctx, pol.ID)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, fleet.device.ID)
	}
	for _, p := range []struct{ base, action, name, id string }{
		{"/api/policies/" + pol.ID, "policy.", pol.Name, pol.ID},
		{"/api/patch-policies/" + pp.ID, "patch.policy.", pp.Name, pp.ID},
	} {
		fingerprint := func() string {
			t.Helper()
			var review struct {
				Fingerprint string `json:"fingerprint"`
			}
			if rec := f.do(http.MethodGet, p.base+"/review", ""); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &review) != nil || review.Fingerprint == "" {
				t.Fatalf("review: %d %s", rec.Code, rec.Body.String())
			}
			return review.Fingerprint
		}
		clean := fingerprint()
		for _, scope := range fleet.scopes() {
			list := exclusionsOf(t, f.do(http.MethodPost, p.base+"/exclusions", jsonBody(scope)))
			if len(list) != 1 || list[0].Scope() != scope || list[0].Name == "" {
				t.Fatalf("leave out %s: %+v", scope, list)
			}
			entry := f.audit(p.action + "exclude")
			var detail map[string]string
			if entry == nil || entry.Target != p.id || json.Unmarshal(entry.Detail, &detail) != nil ||
				detail["scope_type"] != scope.ScopeType || detail["scope_id"] != scope.ScopeID || detail["policy"] != p.name {
				t.Fatalf("audit of leaving out %s: %+v", scope, entry)
			}
			label := detail["name"]
			if scope.ScopeType == models.ScopeAgent {
				label = detail["hostname"]
			}
			if label != list[0].Name {
				t.Fatalf("the audit names %q, the list %q", label, list[0].Name)
			}
			if fingerprint() == clean {
				t.Fatalf("leaving out %s did not change the review", scope)
			}
			if p.id == pol.ID && reached() {
				t.Fatalf("the device assigned by itself is reached with its %s left out", scope.ScopeType)
			}
			url := p.base + "/exclusions/" + scope.ScopeType + "/" + scope.ScopeID
			if list := exclusionsOf(t, f.do(http.MethodDelete, url, "")); len(list) != 0 || f.audit(p.action+"include") == nil {
				t.Fatalf("put back %s: %+v", scope, list)
			}
			if rec := f.do(http.MethodDelete, url, ""); rec.Code != http.StatusNotFound {
				t.Fatalf("put back %s twice = %d", scope, rec.Code)
			}
		}
		if fingerprint() != clean {
			t.Fatal("putting everything back did not restore the review")
		}

		// The form from when only a device could be left out: same request,
		// same fields in the answer, same URL to remove it.
		rec := f.do(http.MethodPost, p.base+"/exclusions", `{"agent_id":"`+fleet.device.ID+`"}`)
		if list := exclusionsOf(t, rec); len(list) != 1 || list[0].AgentID != fleet.device.ID || list[0].Hostname != fleet.device.Hostname {
			t.Fatalf("agent_id: %s", rec.Body.String())
		}
		if list := exclusionsOf(t, f.do(http.MethodDelete, p.base+"/exclusions/"+fleet.device.ID, "")); len(list) != 0 {
			t.Fatalf("the device URL left %+v", list)
		}

		for body, want := range map[string]int{
			`{"scope_type":"site","scope_id":"` + uuid.NewString() + `"}`:           http.StatusNotFound,
			`{"scope_type":"site","scope_id":"` + fleet.client + `"}`:               http.StatusNotFound,
			`{"scope_type":"global","scope_id":"` + models.GlobalScopeID + `"}`:     http.StatusBadRequest,
			`{"scope_type":"site","scope_id":"` + fleet.site + `","role":"server"}`: http.StatusBadRequest,
			`{"scope_type":"site","scope_id":"HQ"}`:                                 http.StatusBadRequest,
		} {
			if rec := f.do(http.MethodPost, p.base+"/exclusions", body); rec.Code != want {
				t.Fatalf("%s = %d, want %d: %s", body, rec.Code, want, rec.Body.String())
			}
		}
	}
	if !reached() {
		t.Fatal("the device is not reached once nothing is left out")
	}
}

// CI-only PostgreSQL: a principal confined to one client reads only the
// exceptions that concern it, in the lists, the reviews and the assistant's
// view, by id or by name; it cannot add or remove one, not even for a scope of
// its own, as it cannot change the policy's assignments.
func TestPolicyScopeExceptionsStayInScopeE2E(t *testing.T) {
	f := newScriptFixture(t)
	ctx := context.Background()
	mine, theirs := newScopeFleet(t, f, "MINE"), newScopeFleet(t, f, "THEIRS")
	pol, err := f.store.CreatePolicy(ctx, "Both "+uuid.NewString()[:6], "", "")
	if err != nil {
		t.Fatal(err)
	}
	pp, err := f.store.CreatePatchPolicy(ctx, &models.PatchPolicy{Name: "Both " + uuid.NewString()[:6], Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	bases := []string{"/api/policies/" + pol.ID, "/api/patch-policies/" + pp.ID}
	for _, base := range bases {
		if rec := f.do(http.MethodPost, base+"/assignments", `{"scope_type":"global"}`); rec.Code != http.StatusCreated {
			t.Fatalf("assign: %d %s", rec.Code, rec.Body.String())
		}
		for _, scope := range append(mine.scopes(), theirs.scopes()...) {
			if rec := f.do(http.MethodPost, base+"/exclusions", jsonBody(scope)); rec.Code != http.StatusOK {
				t.Fatalf("leave out %s: %d %s", scope, rec.Code, rec.Body.String())
			}
		}
		if list := exclusionsOf(t, f.do(http.MethodGet, base+"/exclusions", "")); len(list) != 8 {
			t.Fatalf("an unrestricted reader sees every exception: %+v", list)
		}
	}
	defer f.asUser(t, "", []string{models.PermPoliciesView, models.PermPoliciesManage, models.PermPatchPoliciesManage},
		[]models.UserScope{{ScopeType: models.ScopeClient, ScopeID: mine.client}})()
	for _, base := range bases {
		for _, path := range []string{"/exclusions", "/review"} {
			rec := f.do(http.MethodGet, base+path, "")
			got := []string{}
			for _, e := range exclusionsOf(t, rec) {
				got = append(got, e.Scope().String())
			}
			want := []string{}
			for _, s := range mine.scopes() {
				want = append(want, s.String())
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%s%s = %v, want %v", base, path, got, want)
			}
			body := rec.Body.String()
			for _, leak := range []string{"THEIRS", theirs.client, theirs.site, theirs.group, theirs.device.ID} {
				if strings.Contains(body, leak) {
					t.Fatalf("%s%s names %s: %s", base, path, leak, body)
				}
			}
		}
		for _, scope := range append(mine.scopes(), theirs.scopes()...) {
			if rec := f.do(http.MethodPost, base+"/exclusions", jsonBody(scope)); rec.Code != http.StatusForbidden {
				t.Fatalf("restricted add of %s = %d %s", scope, rec.Code, rec.Body.String())
			}
			if rec := f.do(http.MethodDelete, base+"/exclusions/"+scope.ScopeType+"/"+scope.ScopeID, ""); rec.Code != http.StatusForbidden {
				t.Fatalf("restricted removal of %s = %d %s", scope, rec.Code, rec.Body.String())
			}
		}
	}
	for _, p := range []struct {
		patch bool
		id    string
	}{{false, pol.ID}, {true, pp.ID}} {
		if list, err := f.store.ListExclusions(ctx, p.patch, p.id); err != nil || len(list) != 8 {
			t.Fatalf("a refused request changed the exceptions: %+v %v", list, err)
		}
	}
}

// Applying an edit makes the console's own requests: exceptions taken back
// first, then the new ones, a device once however it was named.
func TestEditStepsCarryScopeExceptions(t *testing.T) {
	s := &Server{}
	for _, kind := range []string{models.EditPolicy, models.EditPatchPolicy} {
		steps := s.editSteps(&models.EditProposal{Kind: kind, TargetID: "p1"}, &store.EditTarget{}, &models.EditChanges{
			ExcludeDevices: []string{"d1"}, IncludeDevices: []string{"d2"},
			ExcludeScopes: []models.ScopeRef{{ScopeType: "site", ScopeID: "s1"}, models.DeviceScope("d1")},
			IncludeScopes: []models.ScopeRef{{ScopeType: "client", ScopeID: "c1"}},
		})
		names := []string{}
		for _, st := range steps {
			names = append(names, st.name)
		}
		if want := []string{"include agent:d2", "include client:c1", "exclude agent:d1", "exclude site:s1"}; !slices.Equal(names, want) {
			t.Fatalf("%s steps = %v, want %v", kind, names, want)
		}
		if p := steps[1].params; p["id"] != "p1" || p["scopeType"] != "client" || p["scopeID"] != "c1" {
			t.Fatalf("removal route = %v", p)
		}
		if body, ok := steps[3].body.(models.ScopeRef); !ok || body.String() != "site:s1" {
			t.Fatalf("addition body = %#v", steps[3].body)
		}
	}
}

// CI-only PostgreSQL: an edit the assistant proposes with a site left out is
// reviewed with the site's name and applied like the same edit by hand; an
// exception added after the proposal makes it stale.
func TestEditProposalWithScopeExceptionsE2E(t *testing.T) {
	f := newScriptFixture(t)
	ctx := context.Background()
	fleet := newScopeFleet(t, f, "ACME")
	pp, err := f.store.CreatePatchPolicy(ctx, &models.PatchPolicy{Name: "Patches " + uuid.NewString()[:6], Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.AddExclusion(ctx, true, pp.ID, models.ScopeRef{ScopeType: models.ScopeClient, ScopeID: fleet.client}, "fixture"); err != nil {
		t.Fatal(err)
	}
	propose := func() string {
		t.Helper()
		target, err := f.store.EditTarget(ctx, models.EditPatchPolicy, pp.ID)
		if err != nil {
			t.Fatal(err)
		}
		p, err := f.store.CreateEditProposal(ctx, &models.EditProposal{Kind: models.EditPatchPolicy, TargetID: pp.ID, BaseHash: target.View.Hash(), Reason: "narrower", ProposedBy: "ai:test",
			Changes: json.RawMessage(`{"exclude_scopes":[{"scope_type":"site","scope_id":"` + fleet.site + `"}],"include_scopes":[{"scope_type":"client","scope_id":"` + fleet.client + `"}]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	stale := propose()
	if err := f.store.AddExclusion(ctx, true, pp.ID, models.ScopeRef{ScopeType: models.ScopeGroup, ScopeID: fleet.group}, "someone else"); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(http.MethodPost, "/api/edit-proposals/"+stale+"/apply", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "stale") {
		t.Fatalf("an exception added after the proposal: %d %s", rec.Code, rec.Body.String())
	}
	id := propose()
	rec := f.do(http.MethodGet, "/api/edit-proposals/"+id, "")
	var review struct {
		Current, Proposed models.EditView
		Names             map[string]string
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &review) != nil || len(review.Current.ExcludedScopes) != 2 || len(review.Proposed.ExcludedScopes) != 2 ||
		review.Names["site:"+fleet.site] != "ACME site" || review.Names["group:"+fleet.group] != "ACME department" || review.Names["client:"+fleet.client] == "" {
		t.Fatalf("review: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodPost, "/api/edit-proposals/"+id+"/apply", ""); rec.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body.String())
	}
	list, err := f.store.ListExclusions(ctx, true, pp.ID)
	if err != nil || len(list) != 2 || list[0].Scope().String() != "site:"+fleet.site || list[1].Scope().String() != "group:"+fleet.group {
		t.Fatalf("exceptions after the edit: %+v %v", list, err)
	}
}
