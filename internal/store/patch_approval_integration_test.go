package store

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// patchApprovalFixture is a schema of its own (the catalog is fleet-wide, so
// another test's patches would change its counts) with two clients, one site
// each.
type patchApprovalFixture struct {
	st           *Store
	ctx          context.Context
	siteA, siteB string
	clientB      string
}

func newPatchApprovalFixture(t *testing.T) patchApprovalFixture {
	t.Helper()
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	st := newIsolatedStore(t, "patch_approval", url)
	f := patchApprovalFixture{st: st, ctx: ctx}
	clientA, err := st.CreateClient(ctx, "client-a")
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := st.CreateClient(ctx, "client-b")
	if err != nil {
		t.Fatal(err)
	}
	siteA, err := st.CreateSite(ctx, clientA.ID, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	siteB, err := st.CreateSite(ctx, clientB.ID, "site-b")
	if err != nil {
		t.Fatal(err)
	}
	f.siteA, f.siteB, f.clientB = siteA.ID, siteB.ID, clientB.ID
	return f
}

func (f patchApprovalFixture) agent(t *testing.T, host, siteID string) string {
	t.Helper()
	a, err := f.st.CreateAgent(f.ctx, host, "linux", "amd64", "1.0.0", "hash-"+host, &siteID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return a.ID
}

// report is one scan: the agent says these packages are missing.
func (f patchApprovalFixture) report(t *testing.T, agentID string, identifiers ...string) {
	t.Helper()
	// These fixtures model authoritative endpoint scans. Legacy reports now
	// merge conservatively and cannot clear or reopen previously resolved work.
	requestID := uuid.NewString()
	if err := f.st.ReservePatchScan(f.ctx, agentID, requestID, true); err != nil {
		t.Fatal(err)
	}
	rep := &protocol.PatchReportMsg{OS: "linux", RequestID: requestID, ScanMode: protocol.PatchScanRefreshed}
	for _, id := range identifiers {
		rep.Patches = append(rep.Patches, protocol.PatchItem{Identifier: id, Title: id, Classification: protocol.PatchSecurity})
	}
	if err := f.st.UpsertPatchReport(f.ctx, agentID, rep); err != nil {
		t.Fatal(err)
	}
}

func (f patchApprovalFixture) status(t *testing.T, agentID, identifier string) string {
	t.Helper()
	rows, err := f.st.ListAgentPatches(f.ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Identifier == identifier {
			return r.Status
		}
	}
	t.Fatalf("%s is not reported on %s", identifier, agentID)
	return ""
}

func (f patchApprovalFixture) catalog(t *testing.T, approval string) map[string]PatchCatalogRow {
	t.Helper()
	rows, err := f.st.PatchCatalog(f.ctx, ReportFilter{}, approval)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]PatchCatalogRow{}
	for _, r := range rows {
		out[r.Identifier] = r
	}
	return out
}

func (f patchApprovalFixture) patchID(t *testing.T, identifier string) string {
	t.Helper()
	r, ok := f.catalog(t, "")[identifier]
	if !ok {
		t.Fatalf("%s is not in the catalog", identifier)
	}
	return r.ID
}

func (f patchApprovalFixture) decide(t *testing.T, identifier, scopeType, scopeID, decision string) int {
	t.Helper()
	n, err := f.st.SetApproval(f.ctx, f.patchID(t, identifier), scopeType, scopeID, decision, "manual", "operator")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func wantStatus(t *testing.T, f patchApprovalFixture, agentID, identifier, want string) {
	t.Helper()
	if got := f.status(t, agentID, identifier); got != want {
		t.Fatalf("%s on %s is %q, want %q", identifier, agentID, got, want)
	}
}

func wantApproval(t *testing.T, f patchApprovalFixture, identifier, want string) PatchCatalogRow {
	t.Helper()
	r, ok := f.catalog(t, "")[identifier]
	if !ok {
		t.Fatalf("%s is not in the catalog", identifier)
	}
	if r.Approval != want {
		t.Fatalf("%s reads %q in the catalog, want %q (%+v)", identifier, r.Approval, want, r)
	}
	return r
}

// The reported bug: an approved patch stopped showing as approved once its
// install was claimed or failed, and approving it again changed nothing,
// because failed rows were outside what an approval touches.
func TestApprovedPatchStaysApprovedThroughItsInstallIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	f.report(t, a1, "openssl")

	if n := f.decide(t, "openssl", "", "", "approve"); n != 1 {
		t.Fatalf("approval changed %d devices, want 1", n)
	}
	wantApproval(t, f, "openssl", PatchApprovalApproved)

	claimed, _, err := f.st.ClaimApprovedPatches(f.ctx, a1, nil)
	if err != nil || len(claimed.Identifiers) != 1 {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	if r := wantApproval(t, f, "openssl", PatchApprovalApproved); r.InstallingCount != 1 {
		t.Fatalf("installing count = %d, want 1", r.InstallingCount)
	}

	if err := f.st.ApplyPatchResult(f.ctx, a1, &protocol.PatchResultMsg{Results: []protocol.PatchResultItem{
		{Identifier: "openssl", Success: false, Error: "dpkg was interrupted"},
	}}); err != nil {
		t.Fatal(err)
	}
	if r := wantApproval(t, f, "openssl", PatchApprovalApproved); r.FailedCount != 1 {
		t.Fatalf("failed count = %d, want 1", r.FailedCount)
	}

	// Approving again is how an operator retries a failed install.
	if n := f.decide(t, "openssl", "", "", "approve"); n != 1 {
		t.Fatalf("re-approving a failed install changed %d devices, want 1", n)
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusApproved)
	rows, _ := f.st.ListAgentPatches(f.ctx, a1)
	if rows[0].Error != "" {
		t.Fatalf("the old failure %q is still on the retried patch", rows[0].Error)
	}
	// Approving what is already approved changes nothing, and says so.
	if n := f.decide(t, "openssl", "", "", "approve"); n != 0 {
		t.Fatalf("a repeated approval changed %d devices, want 0", n)
	}
}

// A device that reports the patch after the decision takes the decision. It
// used to land in 'missing', so a fleet-wide approval read as partial (and its
// device was never installed) as soon as one more machine scanned.
func TestLateReporterTakesTheRecordedDecisionIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	f.report(t, a1, "openssl", "vim")
	f.decide(t, "openssl", "", "", "approve")
	f.decide(t, "vim", "", "", "decline")

	a2 := f.agent(t, "a2", f.siteA)
	b1 := f.agent(t, "b1", f.siteB)
	f.report(t, a2, "openssl", "vim", "curl")
	f.report(t, b1, "openssl", "vim")

	for _, id := range []string{a2, b1} {
		wantStatus(t, f, id, "openssl", models.PatchStatusApproved)
		wantStatus(t, f, id, "vim", models.PatchStatusExcluded)
	}
	wantStatus(t, f, a2, "curl", models.PatchStatusMissing)
	if r := wantApproval(t, f, "openssl", PatchApprovalApproved); r.ApprovedCount != 3 || r.MissingCount != 3 {
		t.Fatalf("openssl counts approved=%d missing=%d, want 3 and 3", r.ApprovedCount, r.MissingCount)
	}
	if r := wantApproval(t, f, "vim", PatchApprovalDeclined); r.DeclinedCount != 3 {
		t.Fatalf("vim declined on %d devices, want 3", r.DeclinedCount)
	}
	wantApproval(t, f, "curl", PatchApprovalPending)

	// A patch the device stops reporting and reports again (a package held back
	// for one scan) comes back in its decided state too.
	f.report(t, a2, "curl")
	f.report(t, a2, "openssl", "curl")
	wantStatus(t, f, a2, "openssl", models.PatchStatusApproved)
}

// A scan that still reports a patch after its install, or while one is in
// flight, put it back to 'missing' and dropped the approval with it.
func TestRescanAfterInstallKeepsTheApprovalIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	f.report(t, a1, "openssl", "zlib")
	f.decide(t, "openssl", "", "", "approve")
	f.decide(t, "zlib", "", "", "approve")
	if _, _, err := f.st.ClaimApprovedPatches(f.ctx, a1, nil); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ApplyPatchResult(f.ctx, a1, &protocol.PatchResultMsg{Results: []protocol.PatchResultItem{
		{Identifier: "zlib", Success: true},
	}}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusInstalling)
	wantStatus(t, f, a1, "zlib", models.PatchStatusInstalled)

	f.report(t, a1, "openssl", "zlib")
	wantStatus(t, f, a1, "openssl", models.PatchStatusApproved)
	wantStatus(t, f, a1, "zlib", models.PatchStatusApproved)

	// Without a decision a re-reported patch is still just missing; a policy's
	// auto-approval is the scheduler's to repeat, not the report's.
	f.report(t, a1, "openssl", "zlib", "curl")
	if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status='installed'
		WHERE agent_id=$1 AND patch_id=(SELECT id FROM patches WHERE identifier='curl')`, a1); err != nil {
		t.Fatal(err)
	}
	f.report(t, a1, "openssl", "zlib", "curl")
	wantStatus(t, f, a1, "curl", models.PatchStatusMissing)
}

// The most specific decision governs a device that reports later, and the
// newest decision replaces the narrower ones inside its scope, so what the
// screen shows after a click is what later scans keep.
func TestNarrowerDecisionsAndTheNewestDecisionIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	b1 := f.agent(t, "b1", f.siteB)
	f.report(t, a1, "openssl")
	f.report(t, b1, "openssl")

	f.decide(t, "openssl", "", "", "approve")
	if n := f.decide(t, "openssl", "site", f.siteB, "decline"); n != 1 {
		t.Fatalf("site decline changed %d devices, want 1", n)
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusApproved)
	wantStatus(t, f, b1, "openssl", models.PatchStatusExcluded)
	wantApproval(t, f, "openssl", PatchApprovalPartial)
	for filter, want := range map[string]bool{PatchApprovalApproved: true, PatchApprovalDeclined: true, PatchApprovalPending: false} {
		if _, ok := f.catalog(t, filter)["openssl"]; ok != want {
			t.Errorf("approved here and declined there: listed under %q = %v, want %v", filter, ok, want)
		}
	}

	// New machines on each site follow their own site's decision.
	a2 := f.agent(t, "a2", f.siteA)
	b2 := f.agent(t, "b2", f.siteB)
	f.report(t, a2, "openssl")
	f.report(t, b2, "openssl")
	wantStatus(t, f, a2, "openssl", models.PatchStatusApproved)
	wantStatus(t, f, b2, "openssl", models.PatchStatusExcluded)

	// A client decision outranks the global one for the client's devices.
	f.decide(t, "openssl", "client", f.clientB, "approve")
	wantStatus(t, f, b1, "openssl", models.PatchStatusApproved)
	b3 := f.agent(t, "b3", f.siteB)
	f.report(t, b3, "openssl")
	wantStatus(t, f, b3, "openssl", models.PatchStatusApproved)

	// A fleet-wide decline replaces the client approval; a machine joining the
	// client afterwards is declined too, not approved by the replaced decision.
	f.decide(t, "openssl", "", "", "decline")
	b4 := f.agent(t, "b4", f.siteB)
	f.report(t, b4, "openssl")
	for _, id := range []string{a1, a2, b1, b2, b3, b4} {
		wantStatus(t, f, id, "openssl", models.PatchStatusExcluded)
	}
	wantApproval(t, f, "openssl", PatchApprovalDeclined)
	if _, ok := f.catalog(t, PatchApprovalApproved)["openssl"]; ok {
		t.Error("a patch declined everywhere is still listed as approved")
	}
	var left int
	if err := f.st.pool.QueryRow(f.ctx, `SELECT count(*) FROM patch_approvals`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 1 {
		t.Fatalf("%d decisions recorded, want only the fleet-wide one", left)
	}
}

// Decisions are scoped by id stored as text; an id in another spelling must
// still match the device it names, and a scope that is not one is refused
// rather than read as the whole fleet.
func TestApprovalScopeIsValidatedAndCanonicalIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1 := f.agent(t, "a1", f.siteA)
	b1 := f.agent(t, "b1", f.siteB)
	f.report(t, a1, "openssl")
	f.report(t, b1, "openssl")

	upper := ""
	for _, c := range f.siteB {
		if c >= 'a' && c <= 'f' {
			c -= 'a' - 'A'
		}
		upper += string(c)
	}
	f.decide(t, "openssl", "site", upper, "approve")
	b2 := f.agent(t, "b2", f.siteB)
	f.report(t, b2, "openssl")
	wantStatus(t, f, b2, "openssl", models.PatchStatusApproved)
	wantStatus(t, f, a1, "openssl", models.PatchStatusMissing)

	id := f.patchID(t, "openssl")
	if _, err := f.st.SetApproval(f.ctx, id, "department", f.siteA, "approve", "manual", "operator"); err == nil {
		t.Fatal("an unknown scope was accepted")
	}
	if _, err := f.st.SetApproval(f.ctx, id, "site", "not-a-uuid", "approve", "manual", "operator"); err == nil {
		t.Fatal("a malformed scope id was accepted")
	}
	wantStatus(t, f, a1, "openssl", models.PatchStatusMissing)
	if _, err := f.st.PatchCatalog(f.ctx, ReportFilter{}, "partial"); err == nil {
		t.Fatal("an unknown catalog filter was accepted")
	}
}

func (f patchApprovalFixture) department(t *testing.T, name, siteID string, agentIDs ...string) string {
	t.Helper()
	g, err := f.st.CreateGroup(f.ctx, name, &siteID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range agentIDs {
		if err := f.st.SetAgentGroup(f.ctx, id, &g.ID); err != nil {
			t.Fatal(err)
		}
	}
	return g.ID
}

// A department sits between its site and its devices: it outranks the site, a
// device outranks it, and a newer decision for the site replaces it.
func TestDepartmentApprovalIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1, a2, a3 := f.agent(t, "a1", f.siteA), f.agent(t, "a2", f.siteA), f.agent(t, "a3", f.siteA)
	b1 := f.agent(t, "b1", f.siteB)
	all := []string{a1, a2, a3, b1}
	for _, id := range all {
		f.report(t, id, "openssl")
	}
	want := func(statuses ...string) {
		t.Helper()
		// Now, and again after each device's next scan.
		for range 2 {
			for i, id := range all {
				wantStatus(t, f, id, "openssl", statuses[i])
				f.report(t, id, "openssl")
			}
		}
	}
	const missing, approved, excluded = models.PatchStatusMissing, models.PatchStatusApproved, models.PatchStatusExcluded
	finance := f.department(t, "finance", f.siteA, a1, a2)

	if n := f.decide(t, "openssl", "group", finance, "approve"); n != 2 {
		t.Fatalf("the department approval changed %d devices, want 2", n)
	}
	want(approved, approved, missing, missing)

	f.decide(t, "openssl", "agent", a1, "decline")
	want(excluded, approved, missing, missing)

	// Approving the department again replaces the decision of its device only.
	f.decide(t, "openssl", "agent", a3, "decline")
	f.decide(t, "openssl", "group", finance, "approve")
	want(approved, approved, excluded, missing)

	// The site takes over the department and every device in it.
	f.decide(t, "openssl", "site", f.siteA, "decline")
	want(excluded, excluded, excluded, missing)
	f.decide(t, "openssl", "group", finance, "approve")
	want(approved, approved, excluded, missing)

	// The fleet takes over all of them.
	f.decide(t, "openssl", "", "", "decline")
	want(excluded, excluded, excluded, excluded)
}

// An approval can leave devices out: they are declined by themselves, and stay
// declined when they scan again.
func TestApprovalLeavesDevicesOutIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	a1, a2 := f.agent(t, "a1", f.siteA), f.agent(t, "a2", f.siteA)
	b1, b2 := f.agent(t, "b1", f.siteB), f.agent(t, "b2", f.siteB)
	all := []string{a1, a2, b1, b2}
	for _, id := range all {
		f.report(t, id, "openssl")
	}
	id := f.patchID(t, "openssl")
	want := func(statuses ...string) {
		t.Helper()
		for range 2 {
			for i, agent := range all {
				wantStatus(t, f, agent, "openssl", statuses[i])
				f.report(t, agent, "openssl")
			}
		}
	}
	const missing, approved, excluded = models.PatchStatusMissing, models.PatchStatusApproved, models.PatchStatusExcluded

	// A device outside the scope, or that does not exist, refuses the whole
	// approval.
	for _, out := range []string{b1, uuid.NewString()} {
		if _, err := f.st.SetApprovalExcept(f.ctx, id, "site", f.siteA, "approve", "manual", "operator", []string{a1, out}); !errors.Is(err, ErrPatchExceptionScope) {
			t.Fatalf("leaving out %s: %v", out, err)
		}
	}
	for _, bad := range []struct{ scope, id, decision, out string }{
		{"site", f.siteA, "decline", a1},
		{"agent", a1, "approve", a1},
		{"site", f.siteA, "approve", "not-a-uuid"},
	} {
		if _, err := f.st.SetApprovalExcept(f.ctx, id, bad.scope, bad.id, bad.decision, "manual", "operator", []string{bad.out}); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	want(missing, missing, missing, missing)

	// The same device twice, in two spellings, is one device.
	n, err := f.st.SetApprovalExcept(f.ctx, id, "", "", "approve", "manual", "operator", []string{a1, strings.ToUpper(a1), b1})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("the approval changed %d devices, want 2", n)
	}
	want(excluded, approved, excluded, approved)
	wantApproval(t, f, "openssl", PatchApprovalPartial)
	devices, err := f.st.PatchDevices(f.ctx, "", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if out := d.AgentID == a1 || d.AgentID == b1; d.Declined != out {
			t.Errorf("%s declined by itself = %v, want %v", d.Hostname, d.Declined, out)
		}
	}

	// A device declined with its whole site was not declined by itself.
	f.decide(t, "openssl", "site", f.siteA, "decline")
	want(excluded, excluded, excluded, approved)
	devices, err = f.st.PatchDevices(f.ctx, "", id)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.Declined != (d.AgentID == b1) {
			t.Errorf("%s declined by itself = %v after the site's decline", d.Hostname, d.Declined)
		}
	}

	// Approving without exceptions brings every device back.
	f.decide(t, "openssl", "", "", "approve")
	want(approved, approved, approved, approved)
}

// The catalog tells an approval for one client from one for everybody, although
// both read "approved" while only that client reports the patch, and lists the
// recorded decisions a user may see.
func TestCatalogSaysWhomADecisionIsForIntegration(t *testing.T) {
	f := newPatchApprovalFixture(t)
	b1, b2 := f.agent(t, "b1", f.siteB), f.agent(t, "b2", f.siteB)
	finance := f.department(t, "finance", f.siteB, b1)
	for _, id := range []string{b1, b2} {
		f.report(t, id, "openssl")
	}
	id := f.patchID(t, "openssl")
	type summary struct {
		fleet              string
		approved, declined PatchDecisionScope
		without            int
	}
	want := func(approval string, want summary) {
		t.Helper()
		r := wantApproval(t, f, "openssl", approval)
		if got := (summary{r.FleetDecision, r.ApprovedFor, r.DeclinedFor, r.WithoutDecisionCount}); got != want {
			t.Fatalf("the catalog says %+v, want %+v", got, want)
		}
	}
	decisions := func(userID string, want ...PatchDecision) {
		t.Helper()
		got, err := f.st.PatchDecisions(f.ctx, userID, id)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("decisions for %q = %+v, want %+v", userID, got, want)
		}
	}
	user := func(scopeType, scopeID string) string {
		t.Helper()
		u, err := f.st.CreateUserWithScopes(f.ctx, "tech-"+uuid.NewString(), "hash", models.RoleTech, []models.UserScope{{ScopeType: scopeType, ScopeID: scopeID}})
		if err != nil {
			t.Fatal(err)
		}
		return u.ID
	}

	want(PatchApprovalPending, summary{})
	decisions("")

	// A policy approved it: devices are approved and nothing is recorded.
	if _, err := f.st.pool.Exec(f.ctx, `UPDATE agent_patches SET status='approved' WHERE patch_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	want(PatchApprovalApproved, summary{without: 2})

	f.decide(t, "openssl", "group", finance, "approve")
	want(PatchApprovalApproved, summary{approved: PatchDecisionScope{Count: 1, Name: "finance", Where: "client-b · site-b"}, without: 1})

	f.decide(t, "openssl", "client", f.clientB, "approve")
	want(PatchApprovalApproved, summary{approved: PatchDecisionScope{Count: 1, Name: "client-b"}})

	f.decide(t, "openssl", "agent", b1, "decline")
	f.decide(t, "openssl", "agent", b2, "decline")
	want(PatchApprovalDeclined, summary{approved: PatchDecisionScope{Count: 1, Name: "client-b"}, declined: PatchDecisionScope{Count: 2}})
	client := PatchDecision{ScopeType: "client", ScopeID: f.clientB, Name: "client-b", Decision: "approve"}
	device := func(id, name string) PatchDecision {
		return PatchDecision{ScopeType: "agent", ScopeID: id, Name: name, Where: "client-b · site-b", Decision: "decline"}
	}
	decisions("", client, device(b1, "b1"), device(b2, "b2"))

	// A user sees the decisions that cover its devices, not the others.
	decisions(user(models.ScopeGroup, finance), client, device(b1, "b1"))
	decisions(user(models.ScopeSite, f.siteA))
	rows, err := f.st.PatchCatalog(f.ctx, ReportFilter{ScopeUserID: user(models.ScopeGroup, finance)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DeclinedFor != (PatchDecisionScope{Count: 1, Name: "b1", Where: "client-b · site-b"}) {
		t.Fatalf("the department's catalog = %+v", rows)
	}

	f.decide(t, "openssl", "", "", "approve")
	f.decide(t, "openssl", "agent", b1, "decline")
	want(PatchApprovalPartial, summary{fleet: "approve", declined: PatchDecisionScope{Count: 1, Name: "b1", Where: "client-b · site-b"}})
	decisions(user(models.ScopeSite, f.siteA), PatchDecision{Decision: "approve"})
	decisions("", PatchDecision{Decision: "approve"}, device(b1, "b1"))

	// The decision for a device that is gone covers nothing.
	if _, err := f.st.pool.Exec(f.ctx, `INSERT INTO patch_approvals (id, patch_id, scope_type, scope_id, decision) VALUES ($1, $2, 'agent', $3, 'decline')`,
		uuid.NewString(), id, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	decisions("", PatchDecision{Decision: "approve"}, device(b1, "b1"))
}
