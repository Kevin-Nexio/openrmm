package api

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/patches"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

// CI-only PostgreSQL; the real authenticated router. The patch status download
// holds exactly the devices the caller may see, is refused without a patches
// or reports permission and for a scope outside the caller's access, guards
// device-written text against spreadsheet formulas, and has a per-principal
// budget that one account cannot spend for another.
func TestPatchStatusReportDownloadE2E(t *testing.T) {
	dsn := os.Getenv("RMM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st := storetest.NewSchema(t, "patch_status_report", dsn)
	h := hub.New()
	handler := (&Server{cfg: &config.Config{APIRateLimit: 10000}, store: st, hub: h, patches: patches.New(st, h)}).Router()

	session := func(name, role string) (*models.User, string) {
		t.Helper()
		u, err := st.CreateUser(ctx, name+"-"+uuid.NewString()[:8], "hash", role)
		if err != nil {
			t.Fatal(err)
		}
		token := auth.NewToken()
		if err = st.CreateSession(ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return u, token
	}
	customRole := func(key string, perms ...string) string {
		t.Helper()
		if _, err := st.CreateRole(ctx, &models.Role{Key: key, Name: "Custom " + key, Permissions: perms}); err != nil {
			t.Fatal(err)
		}
		return key
	}
	_, adminToken := session("report-admin", models.RoleAdmin)
	scoped, scopedToken := session("report-scoped", models.RoleTech)
	_, patchesOnlyToken := session("report-patches", customRole("patches-viewer", models.PermPatchesView))
	_, noAccessToken := session("report-none", customRole("devices-viewer", models.PermDevicesView))
	_, burstToken := session("report-burst", models.RoleAdmin)

	clientA, err := st.CreateClient(ctx, "client-a")
	if err != nil {
		t.Fatal(err)
	}
	clientB, err := st.CreateClient(ctx, "client-b")
	if err != nil {
		t.Fatal(err)
	}
	site := func(clientID, name string) string {
		s, err := st.CreateSite(ctx, clientID, name)
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	siteA1, siteA2, siteB := site(clientA.ID, "a1"), site(clientA.ID, "a2"), site(clientB.ID, "b")
	agent := func(host, siteID string) *models.Agent {
		a, err := st.CreateAgent(ctx, host, "linux", "amd64", "test", "hash-"+uuid.NewString(), &siteID, nil)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	// The hostname and the reboot reason are written by the device.
	hostile := agent(`=HYPERLINK("http://attacker.invalid","open")`, siteA1)
	plain := agent("plain-a2", siteA2)
	other := agent("other-b", siteB)

	// The hostile device has a verified refreshed scan with one security patch
	// and an OS-reported pending reboot; plain-a2 never scanned.
	requestID := uuid.NewString()
	if err = st.ReservePatchScan(ctx, hostile.ID, requestID, true); err != nil {
		t.Fatal(err)
	}
	if err = st.UpsertPatchReport(ctx, hostile.ID, &protocol.PatchReportMsg{OS: "linux", RequestID: requestID,
		ScanMode: protocol.PatchScanRefreshed, Patches: []protocol.PatchItem{{Identifier: "openssl", Title: "OpenSSL", Classification: protocol.PatchSecurity}}}); err != nil {
		t.Fatal(err)
	}
	if err = st.SetAgentStatus(ctx, hostile.ID, models.AgentOnline); err != nil {
		t.Fatal(err)
	}
	if err = st.ObserveReboot(ctx, hostile.ID, &protocol.RebootStatus{Status: "required", Reason: "@SUM(A1)", BootID: "boot-1"}); err != nil {
		t.Fatal(err)
	}
	if err = st.UpsertPatchReport(ctx, other.ID, &protocol.PatchReportMsg{OS: "linux"}); err != nil {
		t.Fatal(err)
	}

	do := func(token, target string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	const path = "/api/reports/compliance/csv"
	download := func(token, target string) map[string]map[string]string {
		t.Helper()
		rec := do(token, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, rec.Code, rec.Body)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
			t.Fatalf("content type %q", ct)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, `attachment; filename="patch-status-`) {
			t.Fatalf("disposition %q", cd)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("cache-control %q", cc)
		}
		records, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
		if err != nil {
			t.Fatalf("not valid CSV: %v", err)
		}
		if !slices.Equal(records[0], patchStatusHeader) {
			t.Fatalf("header %v", records[0])
		}
		byAgent := map[string]map[string]string{}
		for _, record := range records[1:] {
			row := map[string]string{}
			for i, name := range patchStatusHeader {
				row[name] = record[i]
			}
			byAgent[row["agent_id"]] = row
		}
		return byAgent
	}
	ids := func(rows map[string]map[string]string) []string {
		out := make([]string, 0, len(rows))
		for id := range rows {
			out = append(out, id)
		}
		slices.Sort(out)
		return out
	}
	sorted := func(v ...string) []string { slices.Sort(v); return v }

	// The whole visible fleet, with device text guarded and real values intact.
	all := download(adminToken, path)
	if got := ids(all); !slices.Equal(got, sorted(hostile.ID, plain.ID, other.ID)) {
		t.Fatalf("unscoped rows: %v", got)
	}
	row := all[hostile.ID]
	for name, want := range map[string]string{
		"hostname": `'=HYPERLINK("http://attacker.invalid","open")`, "reboot_reason": "'@SUM(A1)",
		"client": "client-a", "site": "a1", "compliance": "critical", "missing_total": "1", "missing_security": "1",
		"reboot_status": "required", "reboot_observation_fresh": "true", "scan_status": "succeeded",
		"scan_freshness": "verified", "scan_mode": "refreshed", "scan_consecutive_failures": "0",
	} {
		if row[name] != want {
			t.Errorf("hostile device %s = %q, want %q", name, row[name], want)
		}
	}
	if row["scan_last_success"] == "" || row["scan_last_success"] != row["scan_last_metadata_refresh"] || row["reboot_checked_at"] == "" {
		t.Errorf("hostile device timestamps: %v", row)
	}
	never := all[plain.ID]
	if never["scan_status"] != "unknown" || never["scan_freshness"] != "unknown" || never["scan_mode"] != "legacy" ||
		never["compliance"] != "unknown" || never["reboot_status"] != "unknown" || never["last_scan"] != "" {
		t.Errorf("never-scanned device: %v", never)
	}
	if all[other.ID]["scan_mode"] != "legacy" || all[other.ID]["compliance"] != "compliant" {
		t.Errorf("legacy report: %v", all[other.ID])
	}

	// Narrowing works, and patches.view alone is enough to download.
	if got := ids(download(patchesOnlyToken, path+"?scope=site&id="+siteA1)); !slices.Equal(got, []string{hostile.ID}) {
		t.Fatalf("site scope: %v", got)
	}

	// A restricted principal gets only its clients' devices and is refused a
	// scope outside them, rather than handed an empty file.
	if err = st.ReplaceUserScopes(ctx, scoped.ID, []models.UserScope{{ScopeType: models.ScopeClient, ScopeID: clientA.ID}}); err != nil {
		t.Fatal(err)
	}
	if got := ids(download(scopedToken, path)); !slices.Equal(got, sorted(hostile.ID, plain.ID)) {
		t.Fatalf("restricted rows: %v", got)
	}
	if rec := do(scopedToken, path+"?scope=client&id="+clientB.ID); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "other-b") {
		t.Fatalf("out-of-scope client: %d %s", rec.Code, rec.Body)
	}
	if rec := do(scopedToken, path+"?scope=site&id="+siteB); rec.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope site: %d %s", rec.Code, rec.Body)
	}
	// An API token bound to the restricted user carries the user's scope too.
	boundToken := auth.NewToken()
	if _, err = st.CreateAPIToken(ctx, auth.Hash(boundToken), "report-integration", models.RoleTech, &scoped.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got := ids(download(boundToken, path)); !slices.Equal(got, sorted(hostile.ID, plain.ID)) {
		t.Fatalf("bound API token rows: %v", got)
	}

	// No permission, no session.
	if rec := do(noAccessToken, path); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "plain-a2") {
		t.Fatalf("without patches/reports permission: %d %s", rec.Code, rec.Body)
	}
	if rec := do("", path); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", rec.Code)
	}

	// The budget is per principal: one account's burst does not lock out
	// another account on the same address.
	for i := 0; i < patchStatusDownloadRateLimit; i++ {
		if rec := do(burstToken, path); rec.Code != http.StatusOK {
			t.Fatalf("burst download %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}
	if rec := do(burstToken, path); rec.Code != http.StatusTooManyRequests || strings.Contains(rec.Body.String(), "plain-a2") {
		t.Fatalf("over budget: %d %s", rec.Code, rec.Body)
	}
	if rec := do(adminToken, path); rec.Code != http.StatusOK {
		t.Fatalf("another principal after the burst: %d %s", rec.Code, rec.Body)
	}
}
