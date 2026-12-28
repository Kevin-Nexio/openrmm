package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// reportWindows is one native Windows scan from an agent that tells feature
// updates apart.
func (f patchApprovalFixture) reportWindows(t *testing.T, agentID string, items ...protocol.PatchItem) {
	t.Helper()
	f.reportWindowsAs(t, agentID, true, items...)
}

func (f patchApprovalFixture) reportWindowsAs(t *testing.T, agentID string, classifiesUpgrades bool, items ...protocol.PatchItem) {
	t.Helper()
	requestID := uuid.NewString()
	if err := f.st.ReservePatchScan(f.ctx, agentID, requestID, false); err != nil {
		t.Fatal(err)
	}
	rep := &protocol.PatchReportMsg{OS: "windows", RequestID: requestID, ScanMode: protocol.PatchScanNative, Patches: items, ClassifiesUpgrades: classifiesUpgrades}
	if err := f.st.UpsertPatchReport(f.ctx, agentID, rep); err != nil {
		t.Fatal(err)
	}
}

func (f patchApprovalFixture) classification(t *testing.T, identifier string) string {
	t.Helper()
	var class string
	if err := f.st.pool.QueryRow(f.ctx, `SELECT classification FROM patches WHERE os='windows' AND identifier=$1`, identifier).Scan(&class); err != nil {
		t.Fatal(err)
	}
	return class
}

// A Windows feature update installs only once a person approves it: a policy
// never approves it, an approval it already gave is withdrawn, and the claim
// sends it in a set of its own.
func TestFeatureUpdatesInstallOnlyWithARecordedApprovalIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "w1", f.siteA)
	f.reportWindows(t, a1,
		protocol.PatchItem{Identifier: "KB5050001", Title: "Cumulative update", Classification: protocol.PatchOther},
		protocol.PatchItem{Identifier: "KB5050002", Title: "Windows 11, version 25H2", Classification: protocol.PatchUpgrade})

	// Even a policy saved with "upgrade" before validation refused it.
	n, err := f.st.AutoApproveForAgent(f.ctx, a1, &models.PatchPolicy{AutoApprove: []string{models.PatchClassOther, models.PatchClassUpgrade}})
	if err != nil || n != 1 {
		t.Fatalf("auto-approve = %d, %v; want only the cumulative update", n, err)
	}
	wantStatus(t, f, a1, "KB5050001", models.PatchStatusApproved)
	wantStatus(t, f, a1, "KB5050002", models.PatchStatusMissing)

	// A feature update a policy approved while it was still "other".
	if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status='approved' WHERE agent_id=$1 AND patch_id=$2`,
		a1, f.patchID(t, "KB5050002")); err != nil {
		t.Fatal(err)
	}
	ids, err := f.st.ApprovedIdentifiers(f.ctx, a1)
	if err != nil || len(ids) != 1 || ids[0] != "KB5050001" {
		t.Fatalf("approved identifiers = %v, %v; want only KB5050001", ids, err)
	}
	patches, featureUpdates, err := f.st.ClaimApprovedPatches(f.ctx, a1, nil)
	if err != nil || !slices.Equal(patches.Identifiers, []string{"KB5050001"}) || len(featureUpdates.Identifiers) != 0 {
		t.Fatalf("claim = %v / %v, %v; want the cumulative update only", patches, featureUpdates, err)
	}
	wantStatus(t, f, a1, "KB5050002", models.PatchStatusApproved)
	if n, err := f.st.ResetAutomaticFeatureUpdateApprovals(f.ctx); err != nil || n != 1 {
		t.Fatalf("reset = %d, %v; want 1", n, err)
	}
	wantStatus(t, f, a1, "KB5050002", models.PatchStatusMissing)

	// A person's approval, here for the site, is kept and installs it alone.
	f.decide(t, "KB5050002", "site", f.siteA, "approve")
	if n, err := f.st.ResetAutomaticFeatureUpdateApprovals(f.ctx); err != nil || n != 0 {
		t.Fatalf("reset after a recorded approval = %d, %v; want 0", n, err)
	}
	patches, featureUpdates, err = f.st.ClaimApprovedPatches(f.ctx, a1, nil)
	if err != nil || len(patches.Identifiers) != 0 || !slices.Equal(featureUpdates.Identifiers, []string{"KB5050002"}) || !featureUpdates.FeatureUpdates {
		t.Fatalf("claim = %v / %v, %v; want the feature update alone, marked", patches, featureUpdates, err)
	}
	// Only a request that has something to install is registered.
	var requests []string
	if err := f.st.pool.QueryRow(f.ctx, `SELECT array_agg(request_id ORDER BY dispatched_at) FROM agent_reboot_patch_results WHERE agent_id=$1 AND request_id<>''`, a1).Scan(&requests); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || requests[1] != featureUpdates.RequestID {
		t.Fatalf("registered requests = %v; want one for each claim", requests)
	}
	wantStatus(t, f, a1, "KB5050002", models.PatchStatusInstalling)
}

// A decline closer to the device wins over a wider approval, as everywhere.
func TestFeatureUpdateDeclinedForTheDeviceIsNotClaimedIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "w1", f.siteA)
	f.reportWindows(t, a1, protocol.PatchItem{Identifier: "KB5050002", Title: "Windows 11, version 25H2", Classification: protocol.PatchUpgrade})
	f.decide(t, "KB5050002", "", "", "approve")
	f.decide(t, "KB5050002", "agent", a1, "decline")
	// Force the row back to approved: only the recorded decisions may count.
	if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status='approved' WHERE agent_id=$1`, a1); err != nil {
		t.Fatal(err)
	}
	if _, featureUpdates, err := f.st.ClaimApprovedPatches(f.ctx, a1, nil); err != nil || len(featureUpdates.Identifiers) != 0 {
		t.Fatalf("claim = %v, %v; want nothing", featureUpdates, err)
	}
}

// Between the report that says an update is a feature update and the next
// scheduler run, a device a policy approved while it was still "other" keeps
// that status. A person's approval reaches it, so it is listed and counted.
func TestFeatureUpdateApprovalCountsAnAutomaticallyApprovedDeviceIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	older, current := f.agent(t, "older", f.siteA), f.agent(t, "current", f.siteA)
	item := protocol.PatchItem{Identifier: "KB5050002", Title: "Windows 11, version 25H2", Classification: protocol.PatchOther}
	f.reportWindowsAs(t, older, false, item)
	if n, err := f.st.AutoApproveForAgent(f.ctx, older, &models.PatchPolicy{AutoApprove: []string{models.PatchClassOther}}); err != nil || n != 1 {
		t.Fatalf("auto-approve = %d, %v; want 1", n, err)
	}
	item.Classification = protocol.PatchUpgrade
	f.reportWindows(t, current, item)
	wantStatus(t, f, older, item.Identifier, models.PatchStatusApproved)

	listed := func(want string) {
		t.Helper()
		rows, err := f.st.PatchDevices(f.ctx, "", f.patchID(t, item.Identifier))
		if err != nil || len(rows) != 2 {
			t.Fatalf("devices = %+v, %v; want 2", rows, err)
		}
		for _, r := range rows {
			if r.Status != want {
				t.Errorf("%s is listed as %s, want %s", r.Hostname, r.Status, want)
			}
		}
	}
	listed(models.PatchStatusMissing)
	if n := f.decide(t, item.Identifier, "site", f.siteA, "approve"); n != 2 {
		t.Fatalf("the approval changed %d devices, want 2", n)
	}
	listed(models.PatchStatusApproved)
}

// Once an agent reports an update as a feature update, an older agent, which
// reports every feature update as "other", does not change the catalog back.
// Any other report still replaces it, so a wrong classification does not last.
func TestFeatureUpdateClassificationSticksIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	current := f.agent(t, "current", f.siteA)
	older := f.agent(t, "older", f.siteA)
	item := func(id, class string) protocol.PatchItem {
		return protocol.PatchItem{Identifier: id, Title: id, Classification: class}
	}

	f.reportWindows(t, current, item("KB5050002", protocol.PatchUpgrade))
	f.reportWindowsAs(t, older, false, item("KB5050002", protocol.PatchOther))
	if got := f.classification(t, "KB5050002"); got != models.PatchClassUpgrade {
		t.Fatalf("after an older agent's report: %q, want upgrade", got)
	}

	f.reportWindowsAs(t, older, false, item("KB5050003", protocol.PatchOther))
	f.reportWindows(t, current, item("KB5050003", protocol.PatchUpgrade))
	if got := f.classification(t, "KB5050003"); got != models.PatchClassUpgrade {
		t.Fatalf("a row an older agent created: %q, want upgrade", got)
	}

	f.reportWindows(t, current, item("KB5050004", protocol.PatchUpgrade))
	f.reportWindowsAs(t, older, false, item("KB5050004", protocol.PatchSecurity))
	if got := f.classification(t, "KB5050004"); got != models.PatchClassSecurity {
		t.Fatalf("a security report after an upgrade one: %q, want security", got)
	}

	// Only Windows has feature updates.
	if err := f.st.UpsertPatchReport(f.ctx, older, &protocol.PatchReportMsg{OS: "linux", Patches: []protocol.PatchItem{item("openssl", protocol.PatchUpgrade)}}); err != nil {
		t.Fatal(err)
	}
	var class string
	if err := f.st.pool.QueryRow(f.ctx, `SELECT classification FROM patches WHERE os='linux' AND identifier='openssl'`).Scan(&class); err != nil || class != models.PatchClassOther {
		t.Fatalf("a Linux package reported as a feature update: %q, %v; want other", class, err)
	}

	// An agent that tells them apart and still says "other" is right.
	f.reportWindows(t, older, item("KB2267602", protocol.PatchUpgrade))
	f.reportWindows(t, current, item("KB2267602", protocol.PatchOther))
	if got := f.classification(t, "KB2267602"); got != models.PatchClassOther {
		t.Fatalf("a wrong upgrade report was not corrected: %q, want other", got)
	}
}

// An automatic restart waits for the install that is running: the agent would
// hold it for hours and restart outside the maintenance window.
func TestAutomaticRebootWaitsForARunningInstallIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "w1", f.siteA)
	f.reportWindows(t, a1, protocol.PatchItem{Identifier: "KB5050002", Title: "Windows 11, version 25H2", Classification: protocol.PatchUpgrade})
	f.decide(t, "KB5050002", "agent", a1, "approve")
	if err := f.st.ObserveReboot(f.ctx, a1, &protocol.RebootStatus{Status: "required", BootID: "boot-one"}); err != nil {
		t.Fatal(err)
	}
	eligible := func() bool {
		t.Helper()
		ids, err := f.st.RebootEligibleAgents(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, a1)
	}
	if !eligible() {
		t.Fatal("a pending restart with no install running is not eligible")
	}
	claim := func() string {
		t.Helper()
		if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status='approved' WHERE agent_id=$1`, a1); err != nil {
			t.Fatal(err)
		}
		_, featureUpdates, err := f.st.ClaimApprovedPatches(f.ctx, a1, nil)
		if err != nil || len(featureUpdates.Identifiers) != 1 {
			t.Fatalf("claim = %v, %v", featureUpdates, err)
		}
		return featureUpdates.RequestID
	}
	first := claim()
	if eligible() {
		t.Fatal("eligible while an install is running")
	}
	if _, err := f.st.ClaimAutomaticRebootRequest(f.ctx, a1); !errors.Is(err, ErrConflict) {
		t.Fatalf("automatic restart claimed during an install: %v", err)
	}
	// The result ends the install, even one that leaves an update out.
	if err := f.st.ApplyPatchResult(f.ctx, a1, &protocol.PatchResultMsg{RequestID: first}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f, a1, "KB5050002", models.PatchStatusInstalling)
	if !eligible() {
		t.Fatal("not eligible after the result arrived")
	}
	// So does the result of an older agent, which does not return the ID.
	claim()
	if eligible() {
		t.Fatal("eligible while a second install is running")
	}
	if err := f.st.ApplyPatchResult(f.ctx, a1, &protocol.PatchResultMsg{Results: []protocol.PatchResultItem{{Identifier: "KB5050002", Error: "failed"}}}); err != nil {
		t.Fatal(err)
	}
	if !eligible() {
		t.Fatal("not eligible after a result without a request ID")
	}
	// An agent that never answered does not hold the restart for good.
	claim()
	if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_reboot_patch_results SET dispatched_at=now()-interval '8 hours' WHERE agent_id=$1`, a1); err != nil {
		t.Fatal(err)
	}
	if !eligible() {
		t.Fatal("an old request still holds the restart")
	}
	if _, err := f.st.ClaimAutomaticRebootRequest(f.ctx, a1); err != nil {
		t.Fatalf("claim after an old install: %v", err)
	}
}
