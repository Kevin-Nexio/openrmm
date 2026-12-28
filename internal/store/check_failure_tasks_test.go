package store

import (
	"context"
	"errors"
	"testing"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/p1ngu/rmm/internal/models"
)

// A failure kept on a run is cut by characters, never inside one.
func TestTruncateRunes(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"", 5, ""},
		{"short", 5, "short"},
		{"longer", 5, "longe"},
		{"ação falhou", 4, "ação"},
		{"日本語のテキスト", 3, "日本語"},
		{"🙂🙂🙂", 2, "🙂🙂"},
	} {
		got := truncateRunes(c.in, c.max)
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("truncateRunes(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

// The timeline event of a run names the run, its task and its job, so the
// console can open the job from the alert.
func TestCheckRunEventMetadata(t *testing.T) {
	job := "job-1"
	meta := checkRunEventMetadata(&models.TaskCheckRun{ID: "run-1", TaskID: "task-1", JobID: &job, Outcome: models.CheckRunStarted}, "Restart Spooler")
	if meta["run_id"] != "run-1" || meta["task_id"] != "task-1" || meta["task_name"] != "Restart Spooler" || meta["outcome"] != models.CheckRunStarted {
		t.Fatalf("metadata = %v", meta)
	}
	if got, ok := meta["job_id"].(*string); !ok || got == nil || *got != job {
		t.Fatalf("job_id = %v", meta["job_id"])
	}
	limited := checkRunEventMetadata(&models.TaskCheckRun{ID: "run-2", TaskID: "task-1", Outcome: models.CheckRunLimit}, "Restart Spooler")
	if got, _ := limited["job_id"].(*string); got != nil {
		t.Fatalf("a run that did not start has a job: %v", limited["job_id"])
	}
}

type fakeRow struct{ err error }

func (r fakeRow) Scan(...any) error { return r.err }

// No run is ErrNotFound, which jobs reads as "not a check's job"; any other
// failure stays itself, so a dispatch never runs without its check.
func TestScanCheckRunErrors(t *testing.T) {
	if _, err := scanCheckRun(fakeRow{pgx.ErrNoRows}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no rows: %v", err)
	}
	broken := errors.New("connection reset")
	if _, err := scanCheckRun(fakeRow{broken}); !errors.Is(err, broken) || errors.Is(err, ErrNotFound) {
		t.Fatalf("other error: %v", err)
	}
}

// A decision is always for an alert: without one nothing is read or written.
func TestClaimCheckRunNeedsAnAlert(t *testing.T) {
	run, decided, err := (&Store{}).ClaimCheckRun(context.Background(), CheckRunClaim{TaskID: "task-1", CheckID: "check-1", AgentID: "a1"})
	if err == nil || run != nil || decided {
		t.Fatalf("claim without an alert: %v %v %v", run, decided, err)
	}
}
