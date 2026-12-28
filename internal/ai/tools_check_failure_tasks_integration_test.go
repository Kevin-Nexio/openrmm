package ai

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

// A task that runs on check failure (#350), proposed through the assistant or
// MCP: it has no targets, it is created switched off, and the user it acts
// for must be able to change every check it runs for.
func TestProposeCheckFailureTaskIntegration(t *testing.T) {
	f := newProposalFixture(t)
	check := func(att models.Attachment, kind, config string) string {
		t.Helper()
		c, err := f.st.CreateCheck(f.ctx, &models.Check{Attachments: []models.Attachment{att}, Type: kind, Name: "check " + kind,
			Config: json.RawMessage(config), Enabled: true, IntervalSec: 60, TimeoutSec: 30, FailureCount: 1, RecoveryCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	mine := check(models.Attachment{AgentID: &f.mineAgent}, models.CheckScript, `{"shell":"bash","script":"exit 0"}`)
	theirs := check(models.Attachment{AgentID: &f.theirAgent}, models.CheckScript, `{"shell":"bash","script":"exit 0"}`)
	rule := check(models.Attachment{AgentID: &f.mineAgent}, models.CheckJobFailure, `{"mode":"alert","scope":"tasks"}`)
	propose := func(extra map[string]any, checks ...string) string {
		args := map[string]any{"name": "Restart Spooler", "shell": "bash", "script": "systemctl restart cups",
			"schedule_kind": models.ScheduleCheckFailure, "trigger_check_ids": checks}
		for k, v := range extra {
			args[k] = v
		}
		b, _ := json.Marshal(args)
		return Execute(f.ctx, f.tc(), "propose_task", b).Output
	}

	out := propose(nil, mine)
	if strings.Contains(out, `"error"`) || !strings.Contains(out, "awaiting_review") {
		t.Fatalf("an in-scope check was refused: %s", out)
	}
	tasks, err := f.st.ListTasks(f.ctx, f.mineAgent, "")
	if err != nil || len(tasks) != 1 {
		t.Fatalf("tasks on the device = %+v, %v", tasks, err)
	}
	if got := tasks[0]; got.Enabled || got.ProposedBy == "" || len(got.Attachments) != 0 || len(got.TriggerCheckIDs) != 1 || got.TriggerCheckIDs[0] != mine {
		t.Fatalf("proposal = %+v, want a disabled, stamped task with no targets", got)
	}

	for what, out := range map[string]string{
		"another company's check": propose(nil, theirs),
		"a server rule":           propose(nil, rule),
		"a target as well":        propose(map[string]any{"agent_id": f.mineAgent}, mine),
		"no check":                propose(nil),
	} {
		if !strings.Contains(out, `"error"`) {
			t.Errorf("%s was accepted: %s", what, out)
		}
	}
	if tasks, _ := f.st.ListTasks(f.ctx, f.theirAgent, ""); len(tasks) != 0 {
		t.Fatalf("a refused proposal wrote %d task(s) on the other company's device", len(tasks))
	}

	// A policy proposal, which only an unrestricted administrator makes,
	// cannot carry one.
	admin := f.tc()
	admin.ScopeUserID = ""
	b, _ := json.Marshal(map[string]any{"name": "Fixes", "assignments": []map[string]any{{"scope_type": "client", "scope_id": f.mineClient}},
		"tasks": []map[string]any{{"name": "Restart Spooler", "shell": "bash", "script": "true", "schedule_kind": models.ScheduleCheckFailure, "trigger_check_ids": []string{mine}}}})
	if out := Execute(f.ctx, admin, "propose_policy", b).Output; !strings.Contains(out, "cannot carry a task that runs on check failure") {
		t.Fatalf("a policy proposal carried a check-failure task: %s", out)
	}
}
