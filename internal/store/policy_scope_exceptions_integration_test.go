package store

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

// department adds a department to the fleet's site and puts devices in it.
func (f fleet) department(t *testing.T, name string, devices ...string) string {
	t.Helper()
	g, err := f.st.CreateGroup(f.ctx, name, &f.site)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.MoveAgents(f.ctx, devices, f.site, &g.ID); err != nil {
		t.Fatal(err)
	}
	return g.ID
}

func (f fleet) enrol(t *testing.T, host, siteID string, groupID *string) string {
	t.Helper()
	a, err := f.st.CreateAgent(f.ctx, host, "windows", "amd64", "0.11.0", "tok-"+uuid.NewString(), &siteID, groupID)
	if err != nil {
		t.Fatal(err)
	}
	return a.ID
}

func (f fleet) exclude(t *testing.T, patch bool, policyID, scopeType, scopeID string) {
	t.Helper()
	if err := f.st.AddExclusion(f.ctx, patch, policyID, models.ScopeRef{ScopeType: scopeType, ScopeID: scopeID}, "admin"); err != nil {
		t.Fatal(err)
	}
}

func (f fleet) include(t *testing.T, patch bool, policyID, scopeType, scopeID string) {
	t.Helper()
	removed, err := f.st.RemoveExclusion(f.ctx, patch, policyID, models.ScopeRef{ScopeType: scopeType, ScopeID: scopeID})
	if err != nil || !removed {
		t.Fatalf("remove the %s exception: %v %v", scopeType, removed, err)
	}
}

// An exception can be a client, a site, a department or a device. It covers
// the devices the scope holds now, so one that joins is left out and one that
// leaves is reached again, and it wins over an assignment for the device
// itself. Run now, the check's coverage and what the device gets all agree
// (fleet.reached).
func TestPolicyScopeExceptionsIntegration(t *testing.T) {
	f := newFleet(t, "scope_except")
	pol, err := f.st.CreatePolicy(f.ctx, "Everyone", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateTask(f.ctx, &models.Task{Attachments: models.OnPolicy(&pol.ID), Name: "Backup", Shell: "sh", Script: "true",
		ScheduleKind: models.ScheduleInterval, IntervalSec: 3600, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	check, err := f.st.CreateCheck(f.ctx, memoryCheck(pol.ID, true, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AssignPolicy(f.ctx, pol.ID, models.ScopeGlobal, models.GlobalScopeID); err != nil {
		t.Fatal(err)
	}
	lab := f.department(t, "Lab", f.winSrv, f.linSrv)
	expect := func(when string, want ...string) {
		t.Helper()
		if got := f.reached(t, pol.ID, check.ID); !slices.Equal(got, sorted(want...)) {
			t.Fatalf("%s: reached %v, want %v", when, got, sorted(want...))
		}
	}
	everyone := []string{f.winWS, f.winSrv, f.mac, f.lin, f.linSrv, f.otherClientServer}
	expect("no exception", everyone...)

	f.exclude(t, false, pol.ID, models.ScopeGroup, lab)
	expect("department left out", f.winWS, f.mac, f.lin, f.otherClientServer)
	// The narrowest assignment there is does not bring the device back.
	if _, err := f.st.AssignPolicy(f.ctx, pol.ID, models.ScopeAgent, f.winSrv); err != nil {
		t.Fatal(err)
	}
	expect("department left out, its device assigned", f.winWS, f.mac, f.lin, f.otherClientServer)
	// A device that joins is left out; one that leaves is reached.
	joined := f.enrol(t, "LAB-NEW", f.site, &lab)
	if err := f.st.SetAgentGroup(f.ctx, f.linSrv, nil); err != nil {
		t.Fatal(err)
	}
	expect("one joined, one left", f.winWS, f.mac, f.lin, f.linSrv, f.otherClientServer)

	// Two exceptions over the same device: taking one back keeps the other.
	f.exclude(t, false, pol.ID, models.ScopeAgent, joined)
	f.include(t, false, pol.ID, models.ScopeGroup, lab)
	expect("only the new device left out", everyone...)
	f.include(t, false, pol.ID, models.ScopeAgent, joined)
	expect("nothing left out", append(slices.Clone(everyone), joined)...)

	f.exclude(t, false, pol.ID, models.ScopeSite, f.otherSite)
	expect("the other site left out", f.winWS, f.winSrv, f.mac, f.lin, f.linSrv, joined)
	if err := f.st.MoveAgents(f.ctx, []string{f.mac}, f.otherSite, nil); err != nil {
		t.Fatal(err)
	}
	expect("the Mac moved there", f.winWS, f.winSrv, f.lin, f.linSrv, joined)
	f.include(t, false, pol.ID, models.ScopeSite, f.otherSite)

	f.exclude(t, false, pol.ID, models.ScopeClient, f.client)
	expect("the client left out", f.mac, f.otherClientServer)
	branch, err := f.st.CreateSite(f.ctx, f.client, "Branch")
	if err != nil {
		t.Fatal(err)
	}
	f.enrol(t, "BRANCH-1", branch.ID, nil)
	expect("a new site of the client", f.mac, f.otherClientServer)

	// A device in no site is in no client, site or department exception.
	if err := f.st.SetAgentSite(f.ctx, f.mac, nil); err != nil {
		t.Fatal(err)
	}
	expect("the Mac unassigned", f.mac, f.otherClientServer)

	list, err := f.st.ListExclusions(f.ctx, false, pol.ID)
	if err != nil || len(list) != 1 || list[0].Scope() != (models.ScopeRef{ScopeType: models.ScopeClient, ScopeID: f.client}) ||
		list[0].Name != "Acme" || list[0].AgentID != "" || list[0].Hostname != "" || list[0].CreatedBy != "admin" || list[0].CreatedAt == "" {
		t.Fatalf("listed exceptions: %+v %v", list, err)
	}
	if removed, err := f.st.RemoveExclusion(f.ctx, false, pol.ID, models.ScopeRef{ScopeType: models.ScopeSite, ScopeID: f.client}); err != nil || removed {
		t.Fatalf("a site exception with the client's id was removed: %v %v", removed, err)
	}
	if err := f.st.AddExclusion(f.ctx, false, pol.ID, models.ScopeRef{ScopeType: models.ScopeGlobal, ScopeID: models.GlobalScopeID}, "admin"); err == nil {
		t.Fatal("every device was accepted as an exception")
	}
	if _, err := f.st.pool.Exec(f.ctx, `INSERT INTO policy_exclusions (policy_id, scope_type, scope_id) VALUES ($1,'global',$2)`, pol.ID, models.GlobalScopeID); err == nil {
		t.Fatal("the database accepted every device as an exception")
	}
}

// The list names every scope and puts the widest first, and the review's
// fingerprint moves with each exception added or taken back.
func TestScopeExceptionsAreListedAndSealedIntegration(t *testing.T) {
	f := newFleet(t, "scope_except_seal")
	lab := f.department(t, "Lab")
	pol, err := f.st.CreatePolicy(f.ctx, "Everyone", "", "")
	if err != nil {
		t.Fatal(err)
	}
	pp, err := f.st.CreatePatchPolicy(f.ctx, &models.PatchPolicy{Name: "Everyone", Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		patch    bool
		id, kind string
	}{{false, pol.ID, models.EditPolicy}, {true, pp.ID, models.EditPatchPolicy}} {
		seal := func() (string, []models.PolicyExclusion) {
			t.Helper()
			if tc.patch {
				r, err := f.st.PatchPolicyReview(f.ctx, tc.id)
				if err != nil {
					t.Fatal(err)
				}
				return r.Fingerprint, r.Exclusions
			}
			r, err := f.st.PolicyReview(f.ctx, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			return r.Fingerprint, r.Exclusions
		}
		first, _ := seal()
		seen := []string{first}
		for _, scope := range [][2]string{{models.ScopeAgent, f.mac}, {models.ScopeGroup, lab}, {models.ScopeSite, f.site}, {models.ScopeClient, f.client}} {
			f.exclude(t, tc.patch, tc.id, scope[0], scope[1])
			now, _ := seal()
			if slices.Contains(seen, now) {
				t.Fatalf("%s: leaving out a %s did not change the fingerprint", tc.kind, scope[0])
			}
			seen = append(seen, now)
		}
		_, list := seal()
		got := []string{}
		for _, e := range list {
			got = append(got, e.ScopeType+" "+e.Name)
		}
		if want := []string{"client Acme", "site HQ", "group Lab", "agent MAC-1"}; !slices.Equal(got, want) {
			t.Fatalf("%s exceptions = %v, want %v", tc.kind, got, want)
		}
		if e := list[3]; e.AgentID != f.mac || e.Hostname != "MAC-1" {
			t.Fatalf("a device exception keeps agent_id and hostname: %+v", e)
		}
		target, err := f.st.EditTarget(f.ctx, tc.kind, tc.id)
		if err != nil || !slices.Equal(target.View.Exclusions, []string{f.mac}) || len(target.View.ExcludedScopes) != 3 {
			t.Fatalf("%s edit view: %+v %v", tc.kind, target.View, err)
		}
		f.include(t, tc.patch, tc.id, models.ScopeClient, f.client)
		if now, _ := seal(); now != seen[3] {
			t.Fatalf("%s: taking the client back did not restore the fingerprint", tc.kind)
		}
	}
}

// Server alert rules resolve their policies with a query of their own: a
// device in a scope the governing policy leaves out falls back to the next
// rule, and to it again when it leaves the scope.
func TestScopeExceptionsApplyToAlertRulesIntegration(t *testing.T) {
	f := newFleet(t, "scope_except_rules")
	rule := func(name, scopeType, scopeID string) string {
		pol, err := f.st.CreatePolicy(f.ctx, name, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.CreateCheck(f.ctx, &models.Check{Attachments: models.OnPolicy(&pol.ID), Name: name, Type: models.CheckConnectivity,
			Config: json.RawMessage(`{"after_min":60}`), IntervalSec: 300, TimeoutSec: 30, FailureCount: 1, RecoveryCount: 1, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.AssignPolicy(f.ctx, pol.ID, scopeType, scopeID); err != nil {
			t.Fatal(err)
		}
		return pol.ID
	}
	fleetWide := rule("fleet", models.ScopeGlobal, models.GlobalScopeID)
	own := rule("device", models.ScopeAgent, f.winSrv)
	lab := f.department(t, "Lab", f.winSrv)
	governs := func(when, agentID, want string) {
		t.Helper()
		all, err := f.st.GoverningRules(f.ctx, models.CheckConnectivity)
		if err != nil {
			t.Fatal(err)
		}
		one, err := f.st.GoverningRuleForAgent(f.ctx, models.CheckConnectivity, agentID)
		if err != nil {
			t.Fatal(err)
		}
		if all[agentID].PolicyID != want || one.PolicyID != want {
			t.Fatalf("%s: governed by %q (alone %q), want %q", when, all[agentID].PolicyID, one.PolicyID, want)
		}
	}
	governs("no exception", f.winSrv, fleetWide)
	for _, scope := range [][2]string{{models.ScopeGroup, lab}, {models.ScopeSite, f.site}, {models.ScopeClient, f.client}, {models.ScopeAgent, f.winSrv}} {
		f.exclude(t, false, fleetWide, scope[0], scope[1])
		governs(scope[0]+" left out", f.winSrv, own)
		governs(scope[0]+" left out, another client's device", f.otherClientServer, fleetWide)
		f.include(t, false, fleetWide, scope[0], scope[1])
	}
	f.exclude(t, false, fleetWide, models.ScopeGroup, lab)
	f.exclude(t, false, own, models.ScopeSite, f.site)
	governs("both left out", f.winSrv, "")
	if err := f.st.SetAgentGroup(f.ctx, f.winSrv, nil); err != nil {
		t.Fatal(err)
	}
	governs("out of the department", f.winSrv, fleetWide)
}

// Patch policies take the same exceptions, a department included although a
// patch policy cannot be assigned to one.
func TestPatchPolicyScopeExceptionsIntegration(t *testing.T) {
	f := newFleet(t, "patch_scope_except")
	pp, err := f.st.CreatePatchPolicy(f.ctx, &models.PatchPolicy{Name: "Everyone", Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range [][2]string{{models.ScopeGlobal, models.GlobalScopeID}, {models.ScopeAgent, f.winSrv}} {
		if err := f.st.AddPatchPolicyAssignment(f.ctx, pp.ID, a[0], a[1], "", ""); err != nil {
			t.Fatal(err)
		}
	}
	covered := func(when, agentID string, want bool) {
		t.Helper()
		pols, err := f.st.PatchPoliciesForAgent(f.ctx, agentID)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(pols, func(p models.PatchPolicy) bool { return p.ID == pp.ID }); got != want {
			t.Fatalf("%s: covered = %v, want %v", when, got, want)
		}
	}
	lab := f.department(t, "Lab", f.winSrv)
	for _, scope := range [][2]string{{models.ScopeGroup, lab}, {models.ScopeSite, f.site}, {models.ScopeClient, f.client}, {models.ScopeAgent, f.winSrv}} {
		covered("before leaving out the "+scope[0], f.winSrv, true)
		f.exclude(t, true, pp.ID, scope[0], scope[1])
		covered(scope[0]+" left out", f.winSrv, false)
		covered(scope[0]+" left out, another client's device", f.otherClientServer, true)
		f.include(t, true, pp.ID, scope[0], scope[1])
	}
	f.exclude(t, true, pp.ID, models.ScopeGroup, lab)
	joined := f.enrol(t, "LAB-NEW", f.site, &lab)
	covered("a device that joined the department", joined, false)
	if err := f.st.SetAgentGroup(f.ctx, joined, nil); err != nil {
		t.Fatal(err)
	}
	covered("a device that left the department", joined, true)
}

// Deleting a client, site, department or device takes its exceptions with it
// and no others, the sites and departments a deleted client cascades to
// included. The devices a deleted department or client leaves behind are
// then reached by whatever assignment covers them.
func TestScopeExceptionsGoWithTheirScopeIntegration(t *testing.T) {
	f := newFleet(t, "scope_except_prune")
	pol, err := f.st.CreatePolicy(f.ctx, "Everyone", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AssignPolicy(f.ctx, pol.ID, models.ScopeGlobal, models.GlobalScopeID); err != nil {
		t.Fatal(err)
	}
	pp, err := f.st.CreatePatchPolicy(f.ctx, &models.PatchPolicy{Name: "Everyone", Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	lab := f.department(t, "Lab", f.winSrv)
	empty, err := f.st.CreateSite(f.ctx, f.client, "Empty")
	if err != nil {
		t.Fatal(err)
	}
	var otherDept string
	if g, err := f.st.CreateGroup(f.ctx, "Other lab", &f.otherSite); err != nil {
		t.Fatal(err)
	} else {
		otherDept = g.ID
	}
	policies := map[bool]string{false: pol.ID, true: pp.ID}
	for patch, id := range policies {
		for _, scope := range [][2]string{{models.ScopeAgent, f.mac}, {models.ScopeAgent, f.lin}, {models.ScopeGroup, lab}, {models.ScopeSite, empty.ID},
			{models.ScopeClient, f.otherClient}, {models.ScopeSite, f.otherSite}, {models.ScopeGroup, otherDept}} {
			f.exclude(t, patch, id, scope[0], scope[1])
		}
	}
	left := func(when string, want ...string) {
		t.Helper()
		for patch, id := range policies {
			list, err := f.st.ListExclusions(f.ctx, patch, id)
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, e := range list {
				got = append(got, e.Scope().String())
			}
			if !slices.Equal(sorted(got...), sorted(want...)) {
				t.Fatalf("%s (patch %v): %v, want %v", when, patch, got, want)
			}
		}
	}
	reached := func(agentID string) bool {
		t.Helper()
		ids, err := f.st.AgentIDsForPolicy(f.ctx, pol.ID)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, agentID)
	}
	if err := f.st.DeleteAgent(f.ctx, f.mac); err != nil {
		t.Fatal(err)
	}
	left("device deleted", "agent:"+f.lin, "group:"+lab, "site:"+empty.ID, "client:"+f.otherClient, "site:"+f.otherSite, "group:"+otherDept)
	if err := f.st.DeleteSite(f.ctx, empty.ID); err != nil {
		t.Fatal(err)
	}
	left("site deleted", "agent:"+f.lin, "group:"+lab, "client:"+f.otherClient, "site:"+f.otherSite, "group:"+otherDept)
	if reached(f.winSrv) || reached(f.otherClientServer) {
		t.Fatal("a device in a scope left out is reached")
	}
	if err := f.st.DeleteGroup(f.ctx, lab); err != nil {
		t.Fatal(err)
	}
	left("department deleted", "agent:"+f.lin, "client:"+f.otherClient, "site:"+f.otherSite, "group:"+otherDept)
	if err := f.st.DeleteClient(f.ctx, f.otherClient); err != nil {
		t.Fatal(err)
	}
	left("client deleted", "agent:"+f.lin)
	if !reached(f.winSrv) || !reached(f.otherClientServer) || reached(f.lin) {
		t.Fatal("only the device left out by itself should still be out of reach")
	}
	// Deleting the policy still takes its exceptions.
	if err := f.st.DeletePolicy(f.ctx, pol.ID); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := f.st.pool.QueryRow(f.ctx, `SELECT count(*) FROM policy_exclusions`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("exceptions of a deleted policy: %d %v", rows, err)
	}
}

// A restricted user sees an exception that covers a device of theirs, and one
// for a scope they control even while it holds no device; nothing else.
func TestExceptionVisibleToUserIntegration(t *testing.T) {
	f := newFleet(t, "scope_except_visible")
	lab := f.department(t, "Lab", f.winSrv)
	empty := f.department(t, "Empty")
	user := func(name string, scopes ...models.UserScope) string {
		u, err := f.st.CreateUserWithScopes(f.ctx, name, "hash", models.RoleTech, scopes)
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	siteUser := user("site", models.UserScope{ScopeType: models.ScopeSite, ScopeID: f.site})
	deviceUser := user("device", models.UserScope{ScopeType: models.ScopeAgent, ScopeID: f.winSrv})
	for _, tc := range []struct {
		who, scopeType, scopeID string
		want                    bool
	}{
		{siteUser, models.ScopeClient, f.client, true},
		{siteUser, models.ScopeSite, f.site, true},
		{siteUser, models.ScopeGroup, lab, true},
		{siteUser, models.ScopeGroup, empty, true},
		{siteUser, models.ScopeAgent, f.mac, true},
		{siteUser, models.ScopeClient, f.otherClient, false},
		{siteUser, models.ScopeSite, f.otherSite, false},
		{siteUser, models.ScopeAgent, f.otherClientServer, false},
		{deviceUser, models.ScopeGroup, lab, true},
		{deviceUser, models.ScopeGroup, empty, false},
		{deviceUser, models.ScopeAgent, f.winSrv, true},
		{deviceUser, models.ScopeAgent, f.mac, false},
	} {
		got, err := f.st.ExceptionVisibleToUser(f.ctx, tc.who, models.ScopeRef{ScopeType: tc.scopeType, ScopeID: tc.scopeID})
		if err != nil || got != tc.want {
			t.Errorf("%s %s visible = %v (%v), want %v", tc.scopeType, tc.scopeID, got, err, tc.want)
		}
	}
}

// Migration 057 keeps every device exception, with who added it and when, and
// what applied before it applies after it.
func TestPolicyScopeExceptionsMigrationIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	st := newMigrationTestStore(t, url)
	ctx := context.Background()
	at := slices.IndexFunc(migrations, func(m migration) bool { return m.name == "policy_scope_exceptions" })
	if at < 0 {
		t.Fatal("the migration is not registered")
	}
	if err := st.migrate(ctx, migrations[:at]); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := st.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	in, out, policy, patch := newID(), newID(), newID(), newID()
	for id, host := range map[string]string{in: "IN", out: "OUT"} {
		exec(`INSERT INTO agents (id, hostname, os, token_hash) VALUES ($1,$2,'windows',$3)`, id, host, "tok-"+id)
	}
	exec(`INSERT INTO policies (id, name) VALUES ($1,'legacy')`, policy)
	exec(`INSERT INTO patch_policies (id, name) VALUES ($1,'legacy')`, patch)
	exec(`INSERT INTO policy_assignments (id, policy_id, scope_type, scope_id) VALUES ($1,$2,'global',$3)`, newID(), policy, models.GlobalScopeID)
	exec(`INSERT INTO policy_exclusions (policy_id, agent_id, created_by, created_at) VALUES ($1,$2,'admin','2026-11-13T10:00:00Z')`, policy, out)
	exec(`INSERT INTO patch_policy_exclusions (policy_id, agent_id, created_by, created_at) VALUES ($1,$2,'admin','2026-11-13T10:00:00Z')`, patch, out)
	for i := 0; i < 2; i++ {
		if err := st.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for isPatch, id := range map[bool]string{false: policy, true: patch} {
		list, err := st.ListExclusions(ctx, isPatch, id)
		if err != nil || len(list) != 1 || list[0].Scope() != models.DeviceScope(out) || list[0].Hostname != "OUT" ||
			list[0].CreatedBy != "admin" || list[0].CreatedAt != "2026-11-13T10:00:00Z" {
			t.Fatalf("patch %v: exceptions after the migration: %+v %v", isPatch, list, err)
		}
	}
	reached, err := st.AgentIDsForPolicy(ctx, policy)
	if err != nil || !slices.Equal(reached, []string{in}) {
		t.Fatalf("reached after the migration: %v %v", reached, err)
	}
	// The device still takes its exceptions with it.
	exec(`DELETE FROM agents WHERE id=$1`, out)
	var rows int
	if err := st.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_exclusions) + (SELECT count(*) FROM patch_policy_exclusions)`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("exceptions of a deleted device: %d %v", rows, err)
	}
	assertCurrentMigrationState(t, st)
}
