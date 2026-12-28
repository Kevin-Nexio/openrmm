package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

// Runs in the PostgreSQL CI job. The scheduler asks LastTaskRunTime for every
// task on every connected device each tick. It must answer for that task on
// that device only, and from idx_jobs_task_agent_created rather than by reading
// every job the task ever made. Migration 045 also drops idx_jobs_task, whose
// lookups the new index's leading column serves.
func TestLastTaskRunTimeIndexIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	st := newIsolatedStore(t, "task_last_run", url)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	var indexDef string
	must(st.pool.QueryRow(ctx, `SELECT COALESCE((SELECT indexdef FROM pg_indexes
		WHERE schemaname = current_schema() AND indexname = 'idx_jobs_task_agent_created'), '')`).Scan(&indexDef))
	if !strings.Contains(indexDef, "(task_id, agent_id, created_at DESC)") || !strings.Contains(indexDef, "WHERE (task_id IS NOT NULL)") {
		t.Fatalf("idx_jobs_task_agent_created = %q, want (task_id, agent_id, created_at DESC) WHERE task_id IS NOT NULL", indexDef)
	}
	var oldIndex bool
	must(st.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_indexes
		WHERE schemaname = current_schema() AND indexname = 'idx_jobs_task')`).Scan(&oldIndex))
	if oldIndex {
		t.Fatal("idx_jobs_task is still there")
	}

	agent := func() string {
		t.Helper()
		a, err := st.CreateAgent(ctx, "SRV-"+uuid.NewString()[:8], "linux", "amd64", "0.13.2", "hash-"+uuid.NewString(), nil, nil)
		must(err)
		return a.ID
	}
	a, b := agent(), agent()
	taskOne, taskTwo := uuid.NewString(), uuid.NewString()
	base := time.Now().UTC().Truncate(time.Second)
	run := func(agentID string, taskID *string, ago time.Duration) {
		t.Helper()
		j, err := st.CreateJob(ctx, &models.Job{
			AgentID: agentID, Type: models.JobRunScript, Shell: models.ShellBash, Script: "true",
			Status: models.JobCompleted, TaskID: taskID, CreatedBy: "scheduler",
		})
		must(err)
		_, err = st.pool.Exec(ctx, `UPDATE jobs SET created_at = $2 WHERE id = $1`, j.ID, base.Add(-ago))
		must(err)
	}
	run(a, &taskOne, 3*time.Hour)
	run(a, &taskOne, time.Hour)      // the answer for taskOne on a
	run(b, &taskOne, 10*time.Minute) // same task, another device
	run(a, &taskTwo, 5*time.Minute)  // same device, another task
	run(a, nil, time.Minute)         // an ad hoc job on the device
	must(func() error { _, err := st.pool.Exec(ctx, `ANALYZE jobs`); return err }())

	got, err := st.LastTaskRunTime(ctx, taskOne, a)
	must(err)
	if want := base.Add(-time.Hour); !got.Equal(want) {
		t.Fatalf("LastTaskRunTime(taskOne, a) = %s, want %s", got, want)
	}
	got, err = st.LastTaskRunTime(ctx, taskOne, b)
	must(err)
	if want := base.Add(-10 * time.Minute); !got.Equal(want) {
		t.Fatalf("LastTaskRunTime(taskOne, b) = %s, want %s", got, want)
	}
	got, err = st.LastTaskRunTime(ctx, uuid.NewString(), a)
	must(err)
	if !got.IsZero() {
		t.Fatalf("LastTaskRunTime for a task that never ran = %s, want zero", got)
	}

	// Planned on the new index. A table this small would be read in full
	// whatever its indexes, so the full and bitmap scans are taken off the
	// table: what is left is the choice between indexes.
	tx, err := st.pool.Begin(ctx)
	must(err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SET LOCAL enable_seqscan = off; SET LOCAL enable_bitmapscan = off`)
	must(err)
	var plan strings.Builder
	// Literals rather than parameters: both are UUIDs this test made, and
	// EXPLAIN does not take bind parameters on every server version.
	if _, err := uuid.Parse(taskOne); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(a); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(ctx, fmt.Sprintf(`EXPLAIN SELECT max(created_at) FROM jobs WHERE task_id = '%s' AND agent_id = '%s'`, taskOne, a))
	must(err)
	for rows.Next() {
		var line string
		must(rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	must(rows.Err())
	if !strings.Contains(plan.String(), "idx_jobs_task_agent_created") {
		t.Fatalf("LastTaskRunTime is not planned on idx_jobs_task_agent_created:\n%s", plan.String())
	}
}
