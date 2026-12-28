package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/models"
)

func TestPatchStatusRecordMatchesHeader(t *testing.T) {
	at := time.Date(2026, 12, 9, 14, 57, 26, 0, time.UTC)
	before := at.Add(-10 * time.Second)
	fresh := true
	full := models.ComplianceRow{
		AgentID: "agent-1", Hostname: "WINDOWS-TEST", Description: "front desk", OS: "windows",
		Client: "Acme", Site: "HQ", Department: "Sales", AgentStatus: "online", Status: "critical",
		MissingTotal: 7, MissingSec: 2, Approved: 1, Failed: 3,
		RebootStatus: "required", RebootReason: "Windows Update", RebootObservationFresh: &fresh,
		RebootCheckedAt: &at, RebootPendingSince: &before, LastScan: &at,
		ScanState: &models.PatchScanState{Status: "succeeded", Freshness: "native", ScanMode: "native",
			LastAttempt: &before, LastSuccess: &at, ConsecutiveFailures: 0},
	}
	record := patchStatusRecord(full)
	if len(record) != len(patchStatusHeader) {
		t.Fatalf("record has %d cells, header %d", len(record), len(patchStatusHeader))
	}
	cell := func(rec []string, name string) string {
		t.Helper()
		for i, h := range patchStatusHeader {
			if h == name {
				return rec[i]
			}
		}
		t.Fatalf("no column %q", name)
		return ""
	}
	for name, want := range map[string]string{
		"hostname": "WINDOWS-TEST", "compliance": "critical", "missing_total": "7", "missing_security": "2",
		"approved": "1", "failed": "3", "reboot_status": "required", "reboot_reason": "Windows Update",
		"reboot_observation_fresh": "true", "reboot_checked_at": "2026-12-09T14:57:26Z",
		"reboot_pending_since": "2026-12-09T14:57:16Z", "scan_status": "succeeded", "scan_freshness": "native",
		"scan_mode": "native", "scan_error": "", "scan_last_attempt": "2026-12-09T14:57:16Z",
		"scan_last_success": "2026-12-09T14:57:26Z", "scan_last_metadata_refresh": "",
		"scan_consecutive_failures": "0", "agent_id": "agent-1",
	} {
		if got := cell(record, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	// A device that never scanned and never reported a reboot reads as
	// unknown, not as an empty, healthy-looking row.
	never := patchStatusRecord(models.ComplianceRow{AgentID: "agent-2", Hostname: "new", Status: "unknown"})
	for name, want := range map[string]string{
		"reboot_status": "unknown", "reboot_observation_fresh": "false", "reboot_checked_at": "",
		"last_scan": "", "scan_status": "unknown", "scan_freshness": "unknown", "scan_mode": "legacy",
		"scan_consecutive_failures": "0", "missing_total": "0",
	} {
		if got := cell(never, name); got != want {
			t.Errorf("never scanned: %s = %q, want %q", name, got, want)
		}
	}
	failed := patchStatusRecord(models.ComplianceRow{ScanState: &models.PatchScanState{Status: "failed",
		ScanMode: "cached", ErrorCode: "refresh_failed", ConsecutiveFailures: 2, Freshness: "unverified"}})
	if cell(failed, "scan_error") != "refresh_failed" || cell(failed, "scan_consecutive_failures") != "2" ||
		cell(failed, "scan_freshness") != "unverified" {
		t.Fatalf("failed scan: %v", failed)
	}
}

// Hostnames and reboot reasons are written by the device; the report must
// reach a spreadsheet as text, never as a formula.
func TestPatchStatusRecordIsSpreadsheetSafe(t *testing.T) {
	var buf bytes.Buffer
	out := &spreadsheetSafeCSV{csv.NewWriter(&buf)}
	_ = out.Write(patchStatusRecord(models.ComplianceRow{Hostname: "=HYPERLINK(\"http://x\")",
		Description: "ok;=1+1", RebootStatus: "required", RebootReason: "@SUM(A1)"}))
	out.Flush()
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	got := rows[0]
	if got[0] != `'=HYPERLINK("http://x")` || got[1] != "ok;'=1+1" || got[13] != "'@SUM(A1)" {
		t.Fatalf("unguarded cells: %q %q %q", got[0], got[1], got[13])
	}
}

func TestPatchStatusDownloadLimiterBudgetsEachPrincipal(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	handler := s.patchStatusDownloadLimiter()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	get := func(principal, addr string) int {
		r := httptest.NewRequest(http.MethodGet, "/api/reports/compliance/csv", nil)
		r.RemoteAddr = addr
		if principal != "" {
			r = r.WithContext(context.WithValue(r.Context(), relayPrincipalKey, principal))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Code
	}
	for i := 0; i < patchStatusDownloadRateLimit; i++ {
		if code := get("user-a", "198.51.100.1:1000"); code != http.StatusOK {
			t.Fatalf("download %d: %d", i+1, code)
		}
	}
	// A new address does not reset the principal's budget.
	if code := get("user-a", "198.51.100.2:1000"); code != http.StatusTooManyRequests {
		t.Fatalf("over budget from a new address: %d", code)
	}
	// Another principal behind the same address keeps its own budget.
	if code := get("user-b", "198.51.100.1:1000"); code != http.StatusOK {
		t.Fatalf("second principal: %d", code)
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/reports/compliance/csv", nil)
	r = r.WithContext(context.WithValue(r.Context(), relayPrincipalKey, "user-a"))
	handler.ServeHTTP(rec, r)
	if !strings.Contains(rec.Body.String(), "too many report downloads") {
		t.Fatalf("429 body: %s", rec.Body)
	}
}
