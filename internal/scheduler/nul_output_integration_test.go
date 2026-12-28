package scheduler

import (
	"testing"

	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// PostgreSQL text cannot hold a NUL. Output with one is stored without it: the
// result used to be refused, so the job stayed "sent", the check kept its old
// state, and the agent sent the same result again every 20 seconds.
func TestOutputWithNULIsStoredIntegration(t *testing.T) {
	f := newCheckTaskFixture(t, false)
	job, err := f.st.CreateJob(f.ctx, &models.Job{AgentID: f.agent.ID, Type: models.JobRunScript, Shell: models.ShellBash,
		Script: "printf 'a\\0b'", Description: "nul", Status: models.JobSent, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := jobs.New(f.st, f.s.hub).OnResult(f.ctx, f.agent.ID, protocol.JobResultMsg{JobID: job.ID, Success: true, Stdout: "a\x00b", Stderr: "\x00warn"}); err != nil {
		t.Fatal(err)
	}
	if job, err = f.st.GetJob(f.ctx, job.ID); err != nil || job.Status != models.JobCompleted || job.Stdout != "ab" || job.Stderr != "warn" {
		t.Fatalf("job = %+v, %v; want it completed with the output", job, err)
	}

	exit := 0.0
	ack, err := f.s.OnCheckResult(f.ctx, f.agent.ID, protocol.CheckResultMsg{CheckID: f.check.ID, Value: &exit, Success: true, Output: "f\x00ine"})
	if err != nil || !ack {
		t.Fatalf("check result: ack %v, %v", ack, err)
	}
	results, err := f.st.ListCheckResults(f.ctx, f.check.ID, f.agent.ID, 10)
	if err != nil || len(results) != 1 || results[0].Output != "fine" {
		t.Fatalf("check results = %+v, %v", results, err)
	}
}
