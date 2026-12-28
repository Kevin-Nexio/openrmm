package ai

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/store"
)

// A proposal is recorded when the assistant makes it, as job.propose is for a
// job: the actor is the assistant acting for its user, the target the new
// object, and the script itself stays on the proposal.
func TestProposalsAreAuditedWhenMadeIntegration(t *testing.T) {
	f := newProposalFixture(t)
	const body = "echo proposal-body-must-not-reach-the-audit-log"
	propose := func(tool string, args map[string]any) string {
		t.Helper()
		b, _ := json.Marshal(args)
		res := Execute(f.ctx, f.tc(), tool, b)
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(res.Output), &out); err != nil || out.ID == "" || strings.Contains(res.Output, `"error"`) {
			t.Fatalf("%s: %s", tool, res.Output)
		}
		return out.ID
	}
	entry := func(action, target string) map[string]any {
		t.Helper()
		entries, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: action, Target: target, Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Action != action {
				continue
			}
			if e.Actor != "ai:tech" {
				t.Errorf("%s actor = %q, want ai:tech", action, e.Actor)
			}
			if strings.Contains(string(e.Detail), "proposal-body") {
				t.Errorf("%s detail carries the script: %s", action, e.Detail)
			}
			var d map[string]any
			if err := json.Unmarshal(e.Detail, &d); err != nil {
				t.Fatal(err)
			}
			return d
		}
		t.Fatalf("no %s entry for %s", action, target)
		return nil
	}

	checkID := propose("propose_check", map[string]any{
		"agent_id": f.mineAgent, "type": "memory", "name": "ram", "warn_threshold": 20, "err_threshold": 10,
	})
	if d := entry("check.propose", checkID); d["name"] != "ram" || d["type"] != "memory" || d["agent_id"] != f.mineAgent {
		t.Errorf("check.propose detail = %v", d)
	}
	taskID := propose("propose_task", map[string]any{
		"agent_id": f.mineAgent, "name": "nightly", "shell": "bash", "script": body,
		"schedule_kind": "interval", "interval_sec": 3600,
	})
	if d := entry("task.propose", taskID); d["name"] != "nightly" || d["schedule_kind"] != "interval" || d["agent_id"] != f.mineAgent {
		t.Errorf("task.propose detail = %v", d)
	}

	// A refused proposal records nothing.
	b, _ := json.Marshal(map[string]any{"agent_id": f.theirAgent, "type": "memory", "name": "theirs", "warn_threshold": 20, "err_threshold": 10})
	if res := Execute(f.ctx, f.tc(), "propose_check", b); !strings.Contains(res.Output, "outside your access scope") {
		t.Fatalf("out-of-scope proposal: %s", res.Output)
	}
	entries, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: "check.propose", Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(string(e.Detail), `"theirs"`) {
			t.Errorf("a refused proposal was audited: %s", e.Detail)
		}
	}
}
