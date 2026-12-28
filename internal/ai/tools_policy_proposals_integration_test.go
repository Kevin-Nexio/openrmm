package ai

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

func policyNames(t *testing.T, f scopeFixture) map[string]bool {
	t.Helper()
	pols, err := f.st.ListPolicies(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, p := range pols {
		out[p.Name] = true
	}
	return out
}

// A model proposes a whole policy — scopes, tasks, checks — in one call. All of
// it is written switched off and reaches no device; a refusal anywhere in the
// request writes nothing at all. These run the real tool against a real
// database (CI only).
func TestProposePolicyInOnePieceIsSwitchedOffIntegration(t *testing.T) {
	f := newScopeFixture(t)
	tc := ToolContext{Store: f.st, Jobs: f.js, Actor: "mcp:api", Permissions: map[string]bool{
		models.PermPoliciesManage: true, models.PermPoliciesView: true, models.PermTasksManage: true, models.PermChecksManage: true,
	}}
	name := "AI baseline " + uuid.NewString()[:8]
	args, _ := json.Marshal(map[string]any{
		"name": name, "description": "Workstations of one client",
		"assignments": []map[string]string{{"scope_type": "client", "scope_id": f.theirClient}, {"scope_type": "client", "scope_id": f.theirClient}},
		// A model that asks for its task switched on gets it switched off.
		"tasks": []map[string]any{{"name": "Clean temp", "shell": "bash", "script": "find /tmp -mtime +7 -delete",
			"schedule_kind": "daily", "run_at_minute": 180, "timezone": "America/Sao_Paulo", "enabled": true}},
		"checks": []map[string]any{{"type": "diskspace", "name": "Disk", "warn_threshold": 20, "err_threshold": 10, "config": map[string]string{"path": "/"}}},
	})
	res := Execute(f.ctx, tc, "propose_policy", args)
	var out struct {
		ID, Status            string
		Scopes, Tasks, Checks int
	}
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil || out.Status != "awaiting_review" || out.Scopes != 1 || out.Tasks != 1 || out.Checks != 1 {
		t.Fatalf("propose_policy: %s", res.Output)
	}
	t.Cleanup(func() { _ = f.st.DeletePolicy(f.ctx, out.ID) })
	review, err := f.st.PolicyReview(f.ctx, out.ID)
	if err != nil {
		t.Fatal(err)
	}
	if review.Policy.Enabled || !review.Policy.Pending || review.Policy.ProposedBy != "mcp:api" || review.PendingTasks != 1 || review.PendingChecks != 1 {
		t.Fatalf("stored proposal: %+v", review)
	}
	if review.Tasks[0].Enabled || review.Checks[0].Enabled || review.Tasks[0].Timezone != "America/Sao_Paulo" {
		t.Fatalf("contents: %+v %+v", review.Tasks[0], review.Checks[0])
	}
	if agents, err := f.st.AgentIDsForPolicy(f.ctx, out.ID); err != nil || len(agents) != 0 {
		t.Fatalf("an unreviewed policy reaches devices: %v %v", agents, err)
	}
	listed := Execute(f.ctx, tc, "list_policies", json.RawMessage(`{}`)).Output
	var pols []models.Policy
	if err := json.Unmarshal([]byte(listed), &pols); err != nil {
		t.Fatalf("list_policies: %s", listed)
	}
	found := false
	for _, p := range pols {
		if p.ID == out.ID {
			found = !p.Enabled && p.Pending
		}
	}
	if !found {
		t.Fatalf("list_policies does not show the proposal switched off and pending: %s", listed)
	}

	// Refusals leave nothing half-created: an unknown scope, and a valid task
	// followed by an invalid one.
	for i, bad := range []map[string]any{
		{"name": name + " scope", "assignments": []map[string]string{{"scope_type": "client", "scope_id": uuid.NewString()}}},
		{"name": name + " tasks", "tasks": []map[string]any{
			{"name": "ok", "shell": "sh", "script": "true", "schedule_kind": "interval", "interval_sec": 600},
			{"name": "bad", "shell": "sh", "script": "true", "schedule_kind": "weekly"},
		}},
	} {
		raw, _ := json.Marshal(bad)
		if res := Execute(f.ctx, tc, "propose_policy", raw); !strings.Contains(res.Output, "error") {
			t.Fatalf("case %d accepted: %s", i, res.Output)
		}
		if policyNames(t, f)[bad["name"].(string)] {
			t.Fatalf("case %d left a policy behind", i)
		}
	}
	// A restricted principal proposes no global policy, whatever it carries.
	scoped := f.scopedContext()
	scoped.Permissions[models.PermPoliciesManage] = true
	if res := Execute(f.ctx, scoped, "propose_policy", args); !strings.Contains(res.Output, "scoped users cannot") {
		t.Fatalf("scoped proposal: %s", res.Output)
	}
}

// A model proposes a patch policy switched off: it covers no device and is
// listed as awaiting review until a person activates it.
func TestProposePatchPolicyIsSwitchedOffIntegration(t *testing.T) {
	f := newScopeFixture(t)
	tc := ToolContext{Store: f.st, Jobs: f.js, Actor: "mcp:api", Permissions: map[string]bool{models.PermPatchPoliciesManage: true}}
	args, _ := json.Marshal(map[string]any{
		"name": "AI weekend " + uuid.NewString()[:8], "auto_approve": []string{"security", "critical"}, "auto_approve_age_days": 3,
		"window_days": []int{0, 6}, "window_start_min": 120, "window_end_min": 360, "timezone": "America/Sao_Paulo", "reboot": "always",
		"assignments": []map[string]string{{"scope_type": "client", "scope_id": f.theirClient}},
	})
	res := Execute(f.ctx, tc, "propose_patch_policy", args)
	var out struct{ ID, Kind, Status string }
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil || out.Status != "awaiting_review" || out.Kind != "patch_policy" {
		t.Fatalf("propose_patch_policy: %s", res.Output)
	}
	t.Cleanup(func() { _ = f.st.DeletePatchPolicy(f.ctx, out.ID) })
	p, err := f.st.GetPatchPolicy(f.ctx, out.ID)
	if err != nil || p.Enabled || !p.Pending || p.Reboot != models.RebootAlways || p.Timezone != "America/Sao_Paulo" || p.WindowStartMin != 120 {
		t.Fatalf("stored proposal: %+v %v", p, err)
	}
	covering, err := f.st.PatchPoliciesForAgent(f.ctx, f.theirAgent)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range covering {
		if c.ID == out.ID {
			t.Fatal("an unreviewed patch policy covers a device")
		}
	}
	if listed := Execute(f.ctx, tc, "list_patch_policies", json.RawMessage(`{}`)).Output; !strings.Contains(listed, out.ID) || !strings.Contains(listed, `"pending":true`) {
		t.Fatalf("list_patch_policies: %s", listed)
	}
	scoped := f.scopedContext()
	scoped.Permissions[models.PermPatchPoliciesManage] = true
	if res := Execute(f.ctx, scoped, "propose_patch_policy", args); !strings.Contains(res.Output, "scoped users cannot") {
		t.Fatalf("scoped patch policy proposal: %s", res.Output)
	}
}

// list_patch_policies shows a principal confined to some clients only the patch
// policies that reach its devices, as the REST listing does; an unrestricted
// principal sees them all.
func TestListPatchPoliciesIsScopedIntegration(t *testing.T) {
	f := newScopeFixture(t)
	suffix := uuid.NewString()[:8]
	mine, err := f.st.CreatePatchPolicy(f.ctx, &models.PatchPolicy{Name: "mine " + suffix, Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := f.st.CreatePatchPolicy(f.ctx, &models.PatchPolicy{Name: "theirs " + suffix, Enabled: true, WindowEndMin: 1439})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.st.DeletePatchPolicy(f.ctx, mine.ID)
		_ = f.st.DeletePatchPolicy(f.ctx, theirs.ID)
	})
	if err := f.st.AddPatchPolicyAssignment(f.ctx, mine.ID, models.ScopeAgent, f.mineAgent); err != nil {
		t.Fatal(err)
	}
	if err := f.st.AddPatchPolicyAssignment(f.ctx, theirs.ID, models.ScopeClient, f.theirClient); err != nil {
		t.Fatal(err)
	}
	scoped := f.scopedContext()
	scoped.Permissions[models.PermPatchPoliciesManage] = true
	out := Execute(f.ctx, scoped, "list_patch_policies", json.RawMessage(`{}`)).Output
	if !strings.Contains(out, mine.ID) || strings.Contains(out, theirs.ID) {
		t.Fatalf("scoped list_patch_policies: %s", out)
	}
	full := ToolContext{Store: f.st, Jobs: f.js, Actor: "admin", Permissions: map[string]bool{models.PermPatchPoliciesManage: true}}
	out = Execute(f.ctx, full, "list_patch_policies", json.RawMessage(`{}`)).Output
	if !strings.Contains(out, mine.ID) || !strings.Contains(out, theirs.ID) {
		t.Fatalf("unrestricted list_patch_policies: %s", out)
	}
}

// A model proposes a policy narrowed by OS and role, fleet-wide, with devices
// left out; all of it is stored as proposed and switched off.
func TestProposePolicyWithTargetingIntegration(t *testing.T) {
	f := newScopeFixture(t)
	tc := ToolContext{Store: f.st, Jobs: f.js, Actor: "mcp:api", Permissions: map[string]bool{models.PermPoliciesManage: true, models.PermPatchPoliciesManage: true}}
	args, _ := json.Marshal(map[string]any{
		"name": "AI servers " + uuid.NewString()[:8],
		"assignments": []map[string]string{
			{"scope_type": "client", "scope_id": f.theirClient, "os": "windows", "role": "server"},
			{"scope_type": "global", "os": "linux"},
		},
		"exclude_devices": []string{f.theirAgent, strings.ToUpper(f.theirAgent)},
	})
	res := Execute(f.ctx, tc, "propose_policy", args)
	var out struct {
		ID       string
		Scopes   int
		Excluded int
	}
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil || out.Scopes != 2 || out.Excluded != 1 {
		t.Fatalf("propose_policy: %s", res.Output)
	}
	t.Cleanup(func() { _ = f.st.DeletePolicy(f.ctx, out.ID) })
	review, err := f.st.PolicyReview(f.ctx, out.ID)
	if err != nil {
		t.Fatal(err)
	}
	if review.Policy.Enabled || len(review.Exclusions) != 1 || review.Exclusions[0].AgentID != f.theirAgent {
		t.Fatalf("stored proposal: %+v", review)
	}
	got := map[string]string{}
	for _, a := range review.Assignments {
		got[a.ScopeType] = a.OS + "/" + a.Role
	}
	if got["client"] != "windows/server" || got["global"] != "linux/" {
		t.Fatalf("stored filters: %v", got)
	}
	bad, _ := json.Marshal(map[string]any{"name": "AI bad " + uuid.NewString()[:8], "exclude_devices": []string{uuid.NewString()}})
	if res := Execute(f.ctx, tc, "propose_policy", bad); !strings.Contains(res.Output, "device not found") {
		t.Fatalf("unknown excluded device: %s", res.Output)
	}

	patchArgs, _ := json.Marshal(map[string]any{"name": "AI ws " + uuid.NewString()[:8],
		"assignments":     []map[string]string{{"scope_type": "global", "role": "workstation"}},
		"exclude_devices": []string{f.mineAgent}})
	res = Execute(f.ctx, tc, "propose_patch_policy", patchArgs)
	var pout struct {
		ID       string
		Excluded int
	}
	if err := json.Unmarshal([]byte(res.Output), &pout); err != nil || pout.Excluded != 1 {
		t.Fatalf("propose_patch_policy: %s", res.Output)
	}
	t.Cleanup(func() { _ = f.st.DeletePatchPolicy(f.ctx, pout.ID) })
	preview, err := f.st.PatchPolicyReview(f.ctx, pout.ID)
	if err != nil || preview.Policy.Enabled || len(preview.Assignments) != 1 || preview.Assignments[0].Role != "workstation" || len(preview.Exclusions) != 1 {
		t.Fatalf("stored patch proposal: %+v %v", preview, err)
	}
}

// A model leaves out a client, a site, a department and a device, in a policy
// and in a patch policy; the same device named twice is one exception; a
// restricted caller can propose none of it.
func TestProposeScopeExceptionsIntegration(t *testing.T) {
	f := newScopeFixture(t)
	tc := ToolContext{Store: f.st, Jobs: f.js, Actor: "mcp:api", Permissions: map[string]bool{models.PermPoliciesManage: true, models.PermPatchPoliciesManage: true}}
	site, err := f.st.CreateSite(f.ctx, f.theirClient, "left-out-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}
	group, err := f.st.CreateGroup(f.ctx, "Lab", &site.ID)
	if err != nil {
		t.Fatal(err)
	}
	exceptions := []map[string]string{
		{"scope_type": "client", "scope_id": f.theirClient}, {"scope_type": "site", "scope_id": strings.ToUpper(site.ID)},
		{"scope_type": "group", "scope_id": group.ID}, {"scope_type": "agent", "scope_id": f.theirAgent}, {"scope_type": "site", "scope_id": site.ID},
	}
	want := []string{"client:" + f.theirClient, "site:" + site.ID, "group:" + group.ID, "agent:" + f.theirAgent}
	propose := func(tc ToolContext, tool string, args map[string]any) (string, string) {
		t.Helper()
		raw, _ := json.Marshal(args)
		out := Execute(f.ctx, tc, tool, raw).Output
		var res struct {
			ID         string `json:"id"`
			ProposalID string `json:"proposal_id"`
		}
		_ = json.Unmarshal([]byte(out), &res)
		return res.ID + res.ProposalID, out
	}
	for _, p := range []struct {
		tool, kind string
		patch      bool
	}{{"propose_policy", models.EditPolicy, false}, {"propose_patch_policy", models.EditPatchPolicy, true}} {
		args := map[string]any{"name": "AI all " + uuid.NewString()[:8], "assignments": []map[string]string{{"scope_type": "global"}},
			"exclude_scopes": exceptions, "exclude_devices": []string{f.theirAgent}}
		id, out := propose(tc, p.tool, args)
		if id == "" {
			t.Fatalf("%s: %s", p.tool, out)
		}
		t.Cleanup(func() {
			if p.patch {
				_ = f.st.DeletePatchPolicy(f.ctx, id)
			} else {
				_ = f.st.DeletePolicy(f.ctx, id)
			}
		})
		stored, err := f.st.ListExclusions(f.ctx, p.patch, id)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, e := range stored {
			got = append(got, e.Scope().String())
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s stored %v, want %v", p.tool, got, want)
		}

		args["exclude_scopes"] = []map[string]string{{"scope_type": "group", "scope_id": site.ID}}
		if id, out := propose(tc, p.tool, args); id != "" || !strings.Contains(out, "scope not found: group") {
			t.Fatalf("%s with a site id as department: %s", p.tool, out)
		}
		args["exclude_scopes"] = []map[string]string{{"scope_type": "client", "scope_id": f.theirClient}}
		scoped := f.scopedContext()
		scoped.Permissions[models.PermPoliciesManage], scoped.Permissions[models.PermPatchPoliciesManage] = true, true
		if id, out := propose(scoped, p.tool, args); id != "" || !strings.Contains(out, "scoped users cannot") {
			t.Fatalf("%s by a restricted caller: %s", p.tool, out)
		}
	}

	// An edit of a live policy: unknown and filtered scopes are refused while
	// the model can still correct them.
	live, err := f.st.CreatePolicy(f.ctx, "live "+uuid.NewString()[:8], "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeletePolicy(f.ctx, live.ID) })
	edit := func(tc ToolContext, scope map[string]string) (string, string) {
		return propose(tc, "propose_policy_edit", map[string]any{"id": live.ID, "reason": "not there", "exclude_scopes": []map[string]string{scope}})
	}
	if id, out := edit(tc, map[string]string{"scope_type": "site", "scope_id": uuid.NewString()}); id != "" || !strings.Contains(out, "scope not found: site") {
		t.Fatalf("unknown site: %s", out)
	}
	if id, out := edit(tc, map[string]string{"scope_type": "site", "scope_id": site.ID, "role": "server"}); id != "" || !strings.Contains(out, "role") {
		t.Fatalf("a filtered exception: %s", out)
	}
	scoped := f.scopedContext()
	scoped.Permissions[models.PermPoliciesManage] = true
	if id, out := edit(scoped, map[string]string{"scope_type": "client", "scope_id": f.theirClient}); id != "" || strings.Contains(out, live.Name) {
		t.Fatalf("a restricted caller proposed an exception: %s", out)
	}
	id, out := edit(tc, map[string]string{"scope_type": "site", "scope_id": strings.ToUpper(site.ID)})
	if id == "" {
		t.Fatalf("propose_policy_edit: %s", out)
	}
	saved, err := f.st.GetEditProposal(f.ctx, id)
	if err != nil || !strings.Contains(string(saved.Changes), site.ID) {
		t.Fatalf("the stored edit: %+v %v", saved, err)
	}

	// The read tool shows a restricted caller only the exceptions that concern
	// it.
	if _, err := f.st.AssignPolicy(f.ctx, live.ID, models.ScopeGlobal, models.GlobalScopeID); err != nil {
		t.Fatal(err)
	}
	mine, err := f.st.GetAgent(f.ctx, f.mineAgent)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []models.ScopeRef{{ScopeType: models.ScopeSite, ScopeID: *mine.SiteID}, {ScopeType: models.ScopeSite, ScopeID: site.ID}, {ScopeType: models.ScopeClient, ScopeID: f.theirClient}} {
		if err := f.st.AddExclusion(f.ctx, false, live.ID, scope, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	scoped.Permissions[models.PermPoliciesView] = true
	raw, _ := json.Marshal(map[string]string{"kind": models.EditPolicy, "id": live.ID})
	seen := Execute(f.ctx, scoped, "get_editable_object", raw).Output
	if !strings.Contains(seen, *mine.SiteID) || strings.Contains(seen, site.ID) || strings.Contains(seen, f.theirClient) {
		t.Fatalf("restricted view of the exceptions: %s", seen)
	}
}
