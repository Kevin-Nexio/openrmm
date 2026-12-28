package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

const (
	triggerCheckA = "11111111-1111-4111-8111-111111111111"
	triggerCheckB = "22222222-2222-4222-8222-222222222222"
)

// An update that leaves a trigger field out keeps the task's value; one that
// sends it, even as the zero value, changes it. A task that is not (or was
// not) one that runs on check failure takes nothing over.
func TestKeepTriggerFields(t *testing.T) {
	existing := &models.Task{ScheduleKind: models.ScheduleCheckFailure, TriggerCheckIDs: []string{triggerCheckA, triggerCheckB},
		TriggerOnWarning: true, TriggerCooldownSec: 1800, TriggerMaxRuns: 7}
	for _, c := range []struct {
		name string
		body string
		kind string
		was  string
		want models.Task
	}{
		{"all left out", `{"name":"x","schedule_kind":"on_check_failure"}`, models.ScheduleCheckFailure, models.ScheduleCheckFailure,
			models.Task{TriggerCheckIDs: []string{triggerCheckA, triggerCheckB}, TriggerOnWarning: true, TriggerCooldownSec: 1800, TriggerMaxRuns: 7}},
		{"some sent", `{"trigger_max_runs":2,"trigger_on_warning":false}`, models.ScheduleCheckFailure, models.ScheduleCheckFailure,
			models.Task{TriggerCheckIDs: []string{triggerCheckA, triggerCheckB}, TriggerOnWarning: false, TriggerCooldownSec: 1800, TriggerMaxRuns: 2}},
		{"checks sent", `{"trigger_check_ids":["` + triggerCheckA + `"]}`, models.ScheduleCheckFailure, models.ScheduleCheckFailure,
			models.Task{TriggerCheckIDs: []string{triggerCheckA}, TriggerOnWarning: true, TriggerCooldownSec: 1800, TriggerMaxRuns: 7}},
		{"switched to interval", `{"schedule_kind":"interval"}`, models.ScheduleInterval, models.ScheduleCheckFailure, models.Task{}},
		{"was interval", `{"schedule_kind":"on_check_failure"}`, models.ScheduleCheckFailure, models.ScheduleInterval, models.Task{}},
		{"not JSON", `not json`, models.ScheduleCheckFailure, models.ScheduleCheckFailure, models.Task{}},
	} {
		// The decoded payload: what the body sent, zero for what it left out.
		got := &models.Task{ScheduleKind: c.kind}
		switch c.name {
		case "some sent":
			got.TriggerMaxRuns = 2
		case "checks sent":
			got.TriggerCheckIDs = []string{triggerCheckA}
		}
		was := *existing
		was.ScheduleKind = c.was
		keepTriggerFields([]byte(c.body), got, &was)
		c.want.ScheduleKind = c.kind
		if !reflect.DeepEqual(*got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, *got, c.want)
		}
	}
}

func taskManagerRequest(method, target, body string, perms ...string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	set := map[string]bool{}
	for _, p := range perms {
		set[p] = true
	}
	ctx := context.WithValue(req.Context(), actorKey, "tech-1")
	ctx = context.WithValue(ctx, roleKey, models.RoleTech)
	ctx = context.WithValue(ctx, permsKey, set)
	return req.WithContext(ctx)
}

// What createTask refuses for a task that runs on check failure before it
// reads anything: a Server with no store would panic past these.
func TestCreateCheckFailureTaskRefusesBeforeReading(t *testing.T) {
	task := func(extra string) string {
		return `{"name":"Restart Spooler","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure"` + extra + `}`
	}
	checks := `,"trigger_check_ids":["` + triggerCheckA + `"]`
	all := []string{models.PermTasksManage, models.PermChecksView}
	for _, c := range []struct {
		name  string
		body  string
		perms []string
		code  int
		want  string
	}{
		{"a device target", task(checks + `,"agent_id":"` + triggerCheckB + `"`), all, 400, "no targets of its own"},
		{"a policy target", task(checks + `,"policy_id":"` + triggerCheckB + `"`), all, 400, "no targets of its own"},
		{"attachments", task(checks + `,"attachments":[{"agent_id":"` + triggerCheckB + `"}]`), all, 400, "no targets of its own"},
		{"no check", task(``), all, 400, "check"},
		{"an id that is not one", task(`,"trigger_check_ids":["spooler"]`), all, 400, "not a valid id"},
		{"a cooldown under a minute", task(checks + `,"trigger_cooldown_sec":59`), all, 400, "cooldown"},
		{"a cooldown over a day", task(checks + `,"trigger_cooldown_sec":86401`), all, 400, "cooldown"},
		{"no runs", task(checks + `,"trigger_max_runs":-1`), all, 400, ""},
		{"too many runs", task(checks + `,"trigger_max_runs":101`), all, 400, ""},
		{"no checks.view", task(checks), []string{models.PermTasksManage}, 403, "checks.view"},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: reached the store (%v)", c.name, r)
				}
			}()
			rec := httptest.NewRecorder()
			(&Server{}).createTask(rec, taskManagerRequest(http.MethodPost, "/api/tasks", c.body, c.perms...))
			if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.want) {
				t.Errorf("%s: %d %s, want %d containing %q", c.name, rec.Code, rec.Body.String(), c.code, c.want)
			}
		}()
	}
}

// requireTriggerChecks asks for checks.view before it looks a check up, so a
// task cannot be used to learn which check ids exist.
func TestRequireTriggerChecksNeedsChecksView(t *testing.T) {
	rec := httptest.NewRecorder()
	if (&Server{}).requireTriggerChecks(rec, taskManagerRequest(http.MethodPost, "/api/tasks", "", models.PermTasksManage), []string{triggerCheckA}) {
		t.Fatal("linked a check without checks.view")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
