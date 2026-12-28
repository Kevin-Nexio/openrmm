package store

import (
	"slices"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// joinSite, joinDepartment and moveTo move devices the way the API does.
func (f patchApprovalFixture) joinSite(t *testing.T, agentID, siteID string) {
	t.Helper()
	if err := f.st.SetAgentSiteChecked(f.ctx, agentID, &siteID, "", true); err != nil {
		t.Fatal(err)
	}
}

func (f patchApprovalFixture) joinDepartment(t *testing.T, agentID string, groupID *string) {
	t.Helper()
	if err := f.st.SetAgentGroupChecked(f.ctx, agentID, groupID, "", true); err != nil {
		t.Fatal(err)
	}
}

func (f patchApprovalFixture) moveTo(t *testing.T, siteID string, groupID *string, agentIDs ...string) {
	t.Helper()
	if err := f.st.MoveAgentsChecked(f.ctx, agentIDs, siteID, groupID, "", true); err != nil {
		t.Fatal(err)
	}
}

// wantClaim checks what an install sends to the device: exactly these patches.
func wantClaim(t *testing.T, f patchApprovalFixture, agentID string, identifiers []string, want ...string) {
	t.Helper()
	ready, err := f.st.ApprovedIdentifiers(f.ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	patches, featureUpdates, err := f.st.ClaimApprovedPatches(f.ctx, agentID, identifiers)
	if err != nil {
		t.Fatal(err)
	}
	got := append(slices.Clone(patches.Identifiers), featureUpdates.Identifiers...)
	slices.Sort(got)
	slices.Sort(ready)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the claim sends %v, want %v", got, want)
	}
	// Without a list of its own, an install takes everything that is ready.
	if identifiers == nil && !slices.Equal(ready, want) {
		t.Fatalf("ready to install: %v, want %v", ready, want)
	}
}

// A patch approved for a site and declined for one of its departments: the
// device that joins the department stops being approved at once, and the one
// that leaves it takes the site's approval.
func TestDeviceJoiningADepartmentTakesItsDecisionIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1, a2 := f.agent(t, "a1", f.siteA), f.agent(t, "a2", f.siteA)
	erp := f.department(t, "erp", f.siteA, a2)
	f.report(t, a1, "openssl")
	f.report(t, a2, "openssl")
	f.decide(t, "openssl", "site", f.siteA, "approve")
	f.decide(t, "openssl", "group", erp, "decline")
	wantStatus(t, f, a1, "openssl", models.PatchStatusApproved)
	wantStatus(t, f, a2, "openssl", models.PatchStatusExcluded)

	f.joinDepartment(t, a1, &erp)
	wantStatus(t, f, a1, "openssl", models.PatchStatusExcluded)
	wantClaim(t, f, a1, nil)
	f.report(t, a1, "openssl")
	wantStatus(t, f, a1, "openssl", models.PatchStatusExcluded)

	f.joinDepartment(t, a2, nil)
	wantStatus(t, f, a2, "openssl", models.PatchStatusApproved)
	wantClaim(t, f, a2, nil, "openssl")
}

// A move to another client leaves the decisions of the old one behind: what is
// decided there applies, and what nobody decided there is pending. A decision
// for the device itself goes with it.
func TestDeviceMovedToAnotherSiteTakesItsDecisionsIntegration(t *testing.T) {
	for name, move := range map[string]func(*testing.T, patchApprovalFixture, string){
		"one device": func(t *testing.T, f patchApprovalFixture, id string) { f.joinSite(t, id, f.siteB) },
		"in bulk":    func(t *testing.T, f patchApprovalFixture, id string) { f.moveTo(t, f.siteB, nil, id) },
		"to a department": func(t *testing.T, f patchApprovalFixture, id string) {
			g := f.department(t, "servers", f.siteB)
			f.moveTo(t, f.siteB, &g, id)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPatchApprovalFixture(t)
			a1, stays := f.agent(t, "a1", f.siteA), f.agent(t, "stays", f.siteA)
			all := []string{"openssl", "vim", "curl", "zlib", "nano", "bash"}
			f.report(t, a1, all...)
			f.report(t, stays, all...)
			f.decide(t, "openssl", "site", f.siteA, "approve")
			f.decide(t, "openssl", "client", f.clientB, "decline")
			f.decide(t, "vim", "site", f.siteA, "decline")
			f.decide(t, "vim", "client", f.clientB, "approve")
			f.decide(t, "curl", "site", f.siteA, "approve")
			f.decide(t, "zlib", "site", f.siteA, "decline")
			f.decide(t, "nano", "agent", a1, "decline")
			f.decide(t, "bash", "", "", "approve")

			move(t, f, a1)
			for id, want := range map[string]string{
				"openssl": models.PatchStatusExcluded, // approved there, declined here
				"vim":     models.PatchStatusApproved, // declined there, approved here
				"curl":    models.PatchStatusMissing,  // approved there, undecided here
				"zlib":    models.PatchStatusMissing,  // declined there, undecided here
				"nano":    models.PatchStatusExcluded, // declined for the device
				"bash":    models.PatchStatusApproved, // approved for the fleet
			} {
				wantStatus(t, f, a1, id, want)
			}
			wantStatus(t, f, stays, "openssl", models.PatchStatusApproved)
			wantStatus(t, f, stays, "vim", models.PatchStatusExcluded)
			wantClaim(t, f, a1, nil, "vim", "bash")
		})
	}
}

// A move changes neither an install under way nor its outcome, except that a
// failed one is declined where the patch is; and a move to where the device
// already is changes nothing, not even what a policy approved.
func TestMoveKeepsInstallsAndSamePlaceKeepsEverythingIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	f.report(t, a1, "openssl", "vim", "curl", "zlib", "nano")
	for id, status := range map[string]string{
		"openssl": models.PatchStatusInstalling,
		"vim":     models.PatchStatusInstalled,
		"curl":    models.PatchStatusFailed,
		"zlib":    models.PatchStatusFailed,
		"nano":    models.PatchStatusApproved, // by a policy: no decision is recorded
	} {
		if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status=$3::text, error=CASE WHEN $3::text='failed' THEN 'it failed' ELSE '' END
			WHERE agent_id=$1 AND patch_id=$2`, a1, f.patchID(t, id), status); err != nil {
			t.Fatal(err)
		}
	}
	f.joinSite(t, a1, f.siteA)
	f.moveTo(t, f.siteA, nil, a1)
	f.joinDepartment(t, a1, nil)
	wantStatus(t, f, a1, "nano", models.PatchStatusApproved)

	for _, id := range []string{"openssl", "vim", "zlib"} {
		f.decide(t, id, "client", f.clientB, "decline")
	}
	f.joinSite(t, a1, f.siteB)
	for id, want := range map[string]string{
		"openssl": models.PatchStatusInstalling,
		"vim":     models.PatchStatusInstalled,
		"curl":    models.PatchStatusFailed,
		"zlib":    models.PatchStatusExcluded,
		"nano":    models.PatchStatusMissing,
	} {
		wantStatus(t, f, a1, id, want)
	}
	// The policy that still covers the device approves its patch again.
	if n, err := f.st.AutoApproveForAgent(f.ctx, a1, &models.PatchPolicy{AutoApprove: []string{models.PatchClassSecurity}}); err != nil || n != 1 {
		t.Fatalf("auto-approve = %d, %v; want 1", n, err)
	}
	wantStatus(t, f, a1, "nano", models.PatchStatusApproved)

	// A refused move changes nothing.
	unknown := "00000000-0000-4000-8000-000000000001"
	if err := f.st.MoveAgentsChecked(f.ctx, []string{a1, unknown}, f.siteA, nil, "", true); err == nil {
		t.Fatal("a move with an unknown device was accepted")
	}
	wantStatus(t, f, a1, "nano", models.PatchStatusApproved)
}

// Whatever the row says, a declined patch is never sent to the device, and the
// next report corrects the row. A row can be out of step after a move that met
// a report, or one made before the server applied decisions to moved devices.
func TestDeclinedPatchIsNeverClaimedIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	f.report(t, a1, "openssl", "vim", "curl")
	f.decide(t, "openssl", "site", f.siteA, "decline")
	f.decide(t, "vim", "site", f.siteA, "approve")
	set := func(status string) {
		t.Helper()
		if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status=$3 WHERE agent_id=$1 AND patch_id=$2`,
			a1, f.patchID(t, "openssl"), status); err != nil {
			t.Fatal(err)
		}
	}

	// A policy does not approve it, and still approves the undecided one, which
	// installs without a recorded decision.
	set(models.PatchStatusMissing)
	if n, err := f.st.AutoApproveForAgent(f.ctx, a1, &models.PatchPolicy{AutoApprove: []string{models.PatchClassSecurity}}); err != nil || n != 1 {
		t.Fatalf("auto-approve = %d, %v; want only curl", n, err)
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusMissing)

	set(models.PatchStatusApproved)
	wantClaim(t, f, a1, []string{"openssl"}) // named: refused; and the others wait
	wantClaim(t, f, a1, nil, "vim", "curl")
	wantStatus(t, f, a1, "openssl", models.PatchStatusApproved)

	// Any report corrects it, one from an agent without scan modes included.
	if err := f.st.UpsertPatchReport(f.ctx, a1, &protocol.PatchReportMsg{OS: "linux", Patches: []protocol.PatchItem{
		{Identifier: "openssl", Title: "openssl", Classification: protocol.PatchSecurity}}}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusExcluded)

	// Approving it again is still what installs it.
	f.decide(t, "openssl", "agent", a1, "approve")
	wantClaim(t, f, a1, nil, "openssl")
}
