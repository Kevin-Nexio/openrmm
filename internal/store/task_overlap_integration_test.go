package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

// Runs in the PostgreSQL CI job. A task whose timeout is longer than its
// interval must not start again over its previous run on the same device. An
// unfinished run holds it only while it could still be running: its timeout (at
// least the ten minutes an older agent keeps) from when it was last queued or
// sent, plus a margin for the result. Past that, a run whose result never came
// back, or a pending one the agent's full queue refused, stops holding it.
func TestHasActiveTaskJobIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	st := newIsolatedStore(t, "task_overlap", url)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	a, err := st.CreateAgent(ctx, "SRV-"+uuid.NewString()[:8], "linux", "amd64", "0.13.1", "hash-"+uuid.NewString(), nil, nil)
	must(err)
	other, err := st.CreateAgent(ctx, "SRV-"+uuid.NewString()[:8], "linux", "amd64", "0.13.1", "hash-"+uuid.NewString(), nil, nil)
	must(err)
	task, err := st.CreateTask(ctx, &models.Task{
		Name: "Backup", Shell: models.ShellBash, Script: "backup.sh", ScheduleKind: models.ScheduleInterval,
		IntervalSec: 300, Enabled: true, TimeoutSec: 7200, Attachments: []models.Attachment{{AgentID: &a.ID}},
	})
	must(err)
	active := func(agentID string) bool {
		t.Helper()
		got, err := st.HasActiveTaskJob(ctx, task.ID, agentID)
		must(err)
		return got
	}
	run := func(status string, timeoutSec int, sentAgo time.Duration) string {
		t.Helper()
		j, err := st.CreateJob(ctx, &models.Job{
			AgentID: a.ID, Type: models.JobRunScript, Shell: models.ShellBash, Script: "backup.sh",
			Status: status, TaskID: &task.ID, CreatedBy: "scheduler", TimeoutSec: timeoutSec,
		})
		must(err)
		_, err = st.pool.Exec(ctx, `UPDATE jobs SET updated_at = now() - make_interval(secs => $2) WHERE id=$1`, j.ID, sentAgo.Seconds())
		must(err)
		return j.ID
	}
	finish := func(id string) {
		t.Helper()
		must(st.SetJobResult(ctx, id, models.JobCompleted, 0, "", ""))
	}

	if active(a.ID) {
		t.Fatal("a task with no runs is active")
	}

	// Sent 1h ago with a 2h limit: may still be running.
	id := run(models.JobSent, 7200, time.Hour)
	if !active(a.ID) {
		t.Fatal("a sent run within its timeout does not hold the task")
	}
	if active(other.ID) {
		t.Fatal("a run on one device holds the task on another")
	}
	finish(id)
	if active(a.ID) {
		t.Fatal("a finished run still holds the task")
	}

	// Sent 3h ago with a 2h limit: the agent stopped it long ago; its result was
	// lost, and it must not hold the task forever.
	id = run(models.JobSent, 7200, 3*time.Hour)
	if active(a.ID) {
		t.Fatal("a sent run past its timeout and margin still holds the task")
	}
	finish(id)

	// Within the margin after its timeout the result may still be on its way.
	id = run(models.JobSent, 7200, 2*time.Hour+time.Minute)
	if !active(a.ID) {
		t.Fatal("a sent run within the result margin does not hold the task")
	}
	finish(id)

	// A 1-minute limit is held for at least the ten minutes an older agent keeps.
	id = run(models.JobSent, 60, 8*time.Minute)
	if !active(a.ID) {
		t.Fatal("a short-limit run is released before an older agent's ten minutes")
	}
	finish(id)

	// A pending run holds the task within the same time. One the agent's full
	// queue refused is re-sent only on reconnect, and must not stop the task
	// on a device that stays connected.
	id = run(models.JobPending, 600, time.Minute)
	if !active(a.ID) {
		t.Fatal("a recently queued run does not hold the task")
	}
	finish(id)
	id = run(models.JobPending, 600, 72*time.Hour)
	if active(a.ID) {
		t.Fatal("a pending run stranded for days still holds the task")
	}
	finish(id)

	// The scheduler's question is answered from the index of unfinished jobs.
	var indexed bool
	must(st.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_jobs_task_unfinished')`).Scan(&indexed))
	if !indexed {
		t.Fatal("idx_jobs_task_unfinished is missing")
	}
}
