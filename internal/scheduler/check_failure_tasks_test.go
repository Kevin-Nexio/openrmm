package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/models"
)

// A task that runs on check failure (#350) has no schedule: the clock never
// starts it, however long ago it last ran.
func TestCheckFailureTaskIsNeverDueByTheClock(t *testing.T) {
	s := &Scheduler{}
	task := &models.Task{ScheduleKind: models.ScheduleCheckFailure, IntervalSec: 60, TriggerCheckIDs: []string{"c1"}}
	now := utc(2026, 12, 8, 12, 0)
	for _, last := range []time.Time{{}, now.Add(-time.Hour), now.Add(-30 * 24 * time.Hour)} {
		if s.taskDue(task, last, now) {
			t.Fatalf("due with last run %v", last)
		}
	}
}

// What decides nothing is settled before the store is read: a Scheduler with
// no store would panic if any of these reached it.
func TestCheckFailureTasksDecideNothingWithoutAFailingAlert(t *testing.T) {
	s := &Scheduler{}
	ctx := context.Background()
	check := &models.Check{ID: "c1", Type: models.CheckScript, Name: "Spooler"}
	failing := &models.CheckState{Status: models.CheckFailing}
	open := &models.Alert{ID: "al1", Status: models.AlertNew}
	for name, c := range map[string]struct {
		check *models.Check
		state *models.CheckState
		alert *models.Alert
	}{
		"no alert":          {check, failing, nil},
		"suppressed alert":  {check, failing, &models.Alert{ID: "al1", Status: models.AlertSuppressed}},
		"resolved alert":    {check, failing, &models.Alert{ID: "al1", Status: models.AlertResolved}},
		"passing state":     {check, &models.CheckState{Status: models.CheckPassing}, open},
		"pending state":     {check, &models.CheckState{Status: "pending"}, open},
		"job failure rule":  {&models.Check{ID: "r1", Type: models.CheckJobFailure}, failing, open},
		"connectivity rule": {&models.Check{ID: "r2", Type: models.CheckConnectivity}, failing, open},
		"patch failure":     {&models.Check{ID: "r3", Type: models.CheckPatchFailure}, failing, open},
		"reboot pending":    {&models.Check{ID: "r4", Type: models.CheckRebootPending}, failing, open},
		"agent outdated":    {&models.Check{ID: "r5", Type: models.CheckAgentOutdated}, failing, open},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: reached the store (%v)", name, r)
				}
			}()
			if err := s.runCheckFailureTasks(ctx, c.check, "a1", c.state, c.alert); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}()
	}
}
