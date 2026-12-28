package models

import (
	"fmt"
	"strings"
	"testing"
)

const (
	check1 = "00000000-0000-4000-8000-000000000001"
	check2 = "00000000-0000-4000-8000-000000000002"
)

func checkFailureTask() *Task {
	return &Task{Name: "Restart Spooler", Shell: ShellPowerShell, Script: "Restart-Service Spooler",
		ScheduleKind: ScheduleCheckFailure, TriggerCheckIDs: []string{check1}}
}

func TestCheckFailureTaskTakesItsDefaults(t *testing.T) {
	task := checkFailureTask()
	task.TriggerCheckIDs = []string{" " + check1 + " ", check2, strings.ToUpper(check1), ""}
	task.IntervalSec, task.RunAtMinutes = 3600, []int{60}
	if err := ValidateSchedule(task); err != nil {
		t.Fatal(err)
	}
	if strings.Join(task.TriggerCheckIDs, ",") != check1+","+check2 {
		t.Fatalf("checks = %v, want each once", task.TriggerCheckIDs)
	}
	if task.TriggerCooldownSec != DefaultTriggerCooldownSec || task.TriggerMaxRuns != DefaultTriggerMaxRuns || task.TriggerOnWarning {
		t.Fatalf("limits = %d s, %d runs, warning %v; want the defaults", task.TriggerCooldownSec, task.TriggerMaxRuns, task.TriggerOnWarning)
	}
	if task.IntervalSec != 0 || len(task.RunAtMinutes) != 0 {
		t.Fatalf("schedule kept: interval %d, times %v", task.IntervalSec, task.RunAtMinutes)
	}
}

func TestCheckFailureTaskRefusesWhatItCannotRun(t *testing.T) {
	agent := "agent-1"
	for name, change := range map[string]func(*Task){
		"no check":          func(task *Task) { task.TriggerCheckIDs = nil },
		"only blank checks": func(task *Task) { task.TriggerCheckIDs = []string{" ", ""} },
		"not an id":         func(task *Task) { task.TriggerCheckIDs = []string{"c1"} },
		"own targets":       func(task *Task) { task.Attachments = OnAgent(&agent) },
		"cooldown too short": func(task *Task) {
			task.TriggerCooldownSec = MinTriggerCooldownSec - 1
		},
		"cooldown too long": func(task *Task) { task.TriggerCooldownSec = MaxTriggerCooldownSec + 1 },
		"no runs":           func(task *Task) { task.TriggerMaxRuns = -1 },
		"too many runs":     func(task *Task) { task.TriggerMaxRuns = MaxTriggerMaxRuns + 1 },
		"too many checks": func(task *Task) {
			task.TriggerCheckIDs = nil
			for i := 0; i <= MaxTriggerChecks; i++ {
				task.TriggerCheckIDs = append(task.TriggerCheckIDs, fmt.Sprintf("00000000-0000-4000-8000-%012d", i))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			task := checkFailureTask()
			change(task)
			if err := ValidateSchedule(task); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// A scheduled task has no checks, and its trigger settings stay at the
// defaults whatever a client sends.
func TestScheduledTaskHasNoTrigger(t *testing.T) {
	task := &Task{ScheduleKind: ScheduleInterval, IntervalSec: 60, TriggerCheckIDs: []string{check1}}
	if err := ValidateSchedule(task); err == nil {
		t.Fatal("an interval task accepted checks")
	}
	task = &Task{ScheduleKind: ScheduleInterval, IntervalSec: 60, TriggerOnWarning: true, TriggerCooldownSec: 5, TriggerMaxRuns: 99}
	if err := ValidateSchedule(task); err != nil {
		t.Fatal(err)
	}
	if task.TriggerOnWarning || task.TriggerCooldownSec != DefaultTriggerCooldownSec || task.TriggerMaxRuns != DefaultTriggerMaxRuns {
		t.Fatalf("trigger settings kept on an interval task: %+v", task)
	}
}
