package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

// Runs in the PostgreSQL CI job. A task that runs on check failure (#350) has
// no targets: it takes none, cannot be run on demand, and who may see and
// change it follows from its checks. A technician restricted to company A
// links only checks they may change, sees a task one of whose checks reaches
// A, and may not change one that also runs for a check in company B.
func TestCheckFailureTaskAPIE2EIntegration(t *testing.T) {
	f := newSharedFixture(t)
	check := func(name string, att models.Attachment, kind, config string) string {
		t.Helper()
		c, err := f.store.CreateCheck(f.ctx, &models.Check{Attachments: []models.Attachment{att}, Type: kind, Name: name,
			Config: json.RawMessage(config), Enabled: true, IntervalSec: 60, TimeoutSec: 30, FailureCount: 1, RecoveryCount: 1})
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	script := models.CheckScript
	onA1 := check("Spooler A1", models.Attachment{AgentID: &f.a1}, script, `{"shell":"bash","script":"exit 0"}`)
	onB1 := check("Spooler B1", models.Attachment{AgentID: &f.b1}, script, `{"shell":"bash","script":"exit 0"}`)
	onPolicy := check("Spooler policy", models.Attachment{PolicyID: &f.policy}, script, `{"shell":"bash","script":"exit 0"}`)
	rule := check("Job failures", models.Attachment{AgentID: &f.a1}, models.CheckJobFailure, `{"mode":"alert","scope":"tasks"}`)
	task := func(checks ...string) string {
		ids, _ := json.Marshal(checks)
		return `{"name":"Restart Spooler","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure","trigger_check_ids":` + string(ids) + `}`
	}
	id := func(body string) string {
		t.Helper()
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil || out.ID == "" {
			t.Fatalf("no id in %s", body)
		}
		return out.ID
	}

	// read returns the task as the list shows it: there is no GET of one task.
	read := func(taskID, what string) string {
		t.Helper()
		var out struct {
			Tasks []json.RawMessage `json:"tasks"`
		}
		if err := json.Unmarshal([]byte(f.expect("GET", "/api/tasks", "", 200, what)), &out); err != nil {
			t.Fatal(err)
		}
		for _, raw := range out.Tasks {
			if strings.Contains(string(raw), `"id":"`+taskID+`"`) {
				return string(raw)
			}
		}
		return ""
	}

	f.expect("POST", "/api/tasks", `{"agent_id":"`+f.a1+`",`+strings.TrimPrefix(task(onA1), "{"), 400, "a target with it")
	f.expect("POST", "/api/tasks", task(), 400, "no check")
	f.expect("POST", "/api/tasks", task(rule), 400, "a server rule")
	shared := id(f.expect("POST", "/api/tasks", task(onA1, onB1), 201, "admin links checks in A and B"))
	body := read(shared, "read it back")
	if !strings.Contains(body, onA1) || !strings.Contains(body, onB1) || !strings.Contains(body, `"trigger_cooldown_sec":900`) {
		t.Fatalf("task = %s", body)
	}
	f.expect("POST", "/api/tasks/"+shared+"/run", "", 409, "run now")
	f.expect("POST", "/api/tasks/"+shared+"/attachments", `{"agent_id":"`+f.a1+`"}`, 409, "attach a target")

	// An update that leaves the trigger out keeps it.
	f.expect("PUT", "/api/tasks/"+shared, `{"name":"Restart Spooler now","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure","trigger_max_runs":5}`, 200, "rename")
	body = read(shared, "read the rename")
	if !strings.Contains(body, onA1) || !strings.Contains(body, onB1) || !strings.Contains(body, `"trigger_max_runs":5`) {
		t.Fatalf("an update without checks lost them: %s", body)
	}

	restore := f.asUser(t, "", []string{models.PermTasksView, models.PermTasksManage, models.PermChecksView, models.PermChecksManage, models.PermDevicesView},
		[]models.UserScope{{ScopeType: models.ScopeClient, ScopeID: f.clientA}})
	own := id(f.expect("POST", "/api/tasks", task(onA1), 201, "restricted on a check in A"))
	f.expect("POST", "/api/tasks", task(onB1), 400, "restricted on a check in B")
	f.expect("POST", "/api/tasks", task(onPolicy), 403, "restricted on a policy check")
	listed := f.expect("GET", "/api/tasks", "", 200, "restricted list")
	if !strings.Contains(listed, own) || !strings.Contains(listed, shared) {
		t.Fatalf("the restricted list misses a task whose check reaches A: %s", listed)
	}
	if strings.Contains(listed, onB1) {
		t.Fatalf("the restricted list leaked out-of-scope trigger check id %s: %s", onB1, listed)
	}
	f.expect("PUT", "/api/tasks/"+shared, task(onA1), 403, "restricted change of a task that runs in B")
	f.expect("DELETE", "/api/tasks/"+shared, "", 403, "restricted delete of a task that runs in B")
	f.expect("PUT", "/api/tasks/"+own, task(onA1, onB1), 400, "restricted links a check in B")
	f.expect("PUT", "/api/tasks/"+own, `{"name":"Restart Spooler","shell":"bash","script":"true","schedule_kind":"on_check_failure","trigger_check_ids":["`+onA1+`"],"trigger_cooldown_sec":30}`, 400, "a cooldown under a minute")
	restore()

	// A technician of another company does not see a task that runs only in A.
	other, err := f.store.CreateClient(f.ctx, "C-"+f.b1[:8])
	if err != nil {
		t.Fatal(err)
	}
	restore = f.asUser(t, "", []string{models.PermTasksView, models.PermDevicesView}, []models.UserScope{{ScopeType: models.ScopeClient, ScopeID: other.ID}})
	if read(own, "another company lists tasks") != "" {
		t.Fatal("another company sees a task that runs only in A")
	}
	f.expect("GET", "/api/tasks/"+own+"/targets", "", 404, "another company reads a task of A")
	restore()

	// A task linked to both an in-scope check and an unattached ("Not in use")
	// check must not be editable or deletable by a restricted technician.
	unattached, err := f.store.CreateCheck(f.ctx, &models.Check{Type: script, Name: "Unattached check",
		Config: json.RawMessage(`{"shell":"bash","script":"exit 0"}`), Enabled: true, IntervalSec: 60, TimeoutSec: 30, FailureCount: 1, RecoveryCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	withUnattached := id(f.expect("POST", "/api/tasks", task(onA1, unattached.ID), 201, "admin links A1 and unattached check"))
	restore = f.asUser(t, "", []string{models.PermTasksView, models.PermTasksManage, models.PermChecksView, models.PermChecksManage, models.PermDevicesView},
		[]models.UserScope{{ScopeType: models.ScopeClient, ScopeID: f.clientA}})
	f.expect("PUT", "/api/tasks/"+withUnattached, task(onA1), 403, "restricted change of task with unattached check")
	f.expect("DELETE", "/api/tasks/"+withUnattached, "", 403, "restricted delete of task with unattached check")
	restore()

	// Unreviewed AI check proposals cannot be linked to an on_check_failure task.
	pendingCheck, err := f.store.CreateCheck(f.ctx, &models.Check{Attachments: []models.Attachment{{AgentID: &f.a1}}, Type: script, Name: "AI check",
		Config: json.RawMessage(`{"shell":"bash","script":"exit 0"}`), Enabled: false, ProposedBy: "mcp:claude", IntervalSec: 60, TimeoutSec: 30, FailureCount: 1, RecoveryCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	f.expect("POST", "/api/tasks", task(pendingCheck.ID), 409, "link unapproved AI check proposal")

	// Expanding a check that triggers an on_check_failure task requires tasks.manage.
	restore = f.asUser(t, "", []string{models.PermChecksView, models.PermChecksManage, models.PermDevicesView}, nil)
	f.expect("POST", "/api/checks/"+onA1+"/attachments", `{"agent_id":"`+f.b1+`"}`, 403, "attach triggered check without tasks.manage")
	restore()

	// GET /api/tasks/{id}/attachments reports the device count from linked checks.
	attResp := f.expect("GET", "/api/tasks/"+own+"/attachments", "", 200, "task attachments reach")
	if !strings.Contains(attResp, `"devices":1`) {
		t.Fatalf("task attachments = %s, want devices:1", attResp)
	}

	// Switching a scheduled task with targets to on_check_failure atomically via clear_targets.
	sched := id(f.expect("POST", "/api/tasks", `{"name":"Scheduled","shell":"bash","script":"true","schedule_kind":"interval","interval_sec":300,"agent_id":"`+f.a1+`"}`, 201, "create scheduled"))
	f.expect("PUT", "/api/tasks/"+sched, `{"name":"Scheduled","shell":"bash","script":"true","schedule_kind":"on_check_failure","trigger_check_ids":["`+onA1+`"],"clear_targets":true}`, 200, "atomic clear_targets switch")
}
