package store

import (
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/models"
)

func TestComplianceStatus(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		row  models.ComplianceRow
		want string
	}{
		{"never scanned", models.ComplianceRow{}, "unknown"},
		{"missing security -> critical", models.ComplianceRow{LastScan: &now, MissingTotal: 3, MissingSec: 1}, "critical"},
		{"failed install -> critical", models.ComplianceRow{LastScan: &now, Failed: 1}, "critical"},
		{"missing non-security -> at_risk", models.ComplianceRow{LastScan: &now, MissingTotal: 2}, "at_risk"},
		{"reboot pending -> at_risk", models.ComplianceRow{LastScan: &now, RebootPending: true}, "at_risk"},
		{"legacy reboot unknown stays compliant", models.ComplianceRow{LastScan: &now}, "compliant"},
		{"unsupported OS unknown reboot stays compliant", models.ComplianceRow{AgentStatus: "online", LastScan: &now, RebootStatus: "unknown", RebootCheckedAt: &now}, "compliant"},
		{"offline clean scan stays compliant", models.ComplianceRow{AgentStatus: "offline", LastScan: &now, RebootStatus: "not_required", RebootCheckedAt: &now}, "compliant"},
		{"clean -> compliant", models.ComplianceRow{AgentStatus: "online", LastScan: &now, RebootStatus: "not_required", RebootCheckedAt: &now}, "compliant"},
		{"clean verified scan -> compliant", models.ComplianceRow{LastScan: &now, ScanState: &models.PatchScanState{Freshness: "verified"}}, "compliant"},
		{"clean cached scan stays compliant", models.ComplianceRow{LastScan: &now, ScanState: &models.PatchScanState{Freshness: "unverified"}}, "compliant"},
		{"clean stale scan stays compliant", models.ComplianceRow{LastScan: &now, ScanState: &models.PatchScanState{Freshness: "stale"}}, "compliant"},
		{"never scanned with scan state -> unknown", models.ComplianceRow{ScanState: &models.PatchScanState{Freshness: "pending"}}, "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := complianceStatus(tc.row); got != tc.want {
				t.Fatalf("complianceStatus = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPatchResultSanitizers(t *testing.T) {
	if got := cleanPatchText("KB123\x00\xffbad"); got != "KB123bad" {
		t.Fatalf("cleanPatchText = %q", got)
	}
	for _, bad := range []string{"", "id\x00nul", "bad\xffutf8", string(make([]byte, 129))} {
		if validPatchRequestID(bad) {
			t.Fatalf("accepted invalid request id %q", bad)
		}
	}
	if !validPatchRequestID("install-123") {
		t.Fatal("rejected valid request id")
	}
}

func TestAgentScopeClause(t *testing.T) {
	if c, a := agentScopeClause("", "", 2); c != "TRUE" || a != nil {
		t.Fatalf("global = (%q,%v)", c, a)
	}
	if c, a := agentScopeClause("agent", "x", 2); c != "agent_id = $2" || len(a) != 1 {
		t.Fatalf("agent = (%q,%v)", c, a)
	}
	if c, _ := agentScopeClause("site", "s", 3); c != "agent_id IN (SELECT id FROM agents WHERE site_id = $3)" {
		t.Fatalf("site = %q", c)
	}
}
