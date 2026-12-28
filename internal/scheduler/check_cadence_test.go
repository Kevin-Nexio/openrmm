package scheduler

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

// The scheduler ticks every 30 seconds and anchors the interval on the last
// dispatch, which is the tick's own time. A check must run on the first tick
// at or after its interval, never one tick later and never a tick early.
func TestCheckDueRunsOnTheFirstTickAtOrAfterTheInterval(t *testing.T) {
	last := time.Date(2026, 12, 12, 2, 31, 0, 0, time.UTC)
	tick := func(n int, jitter time.Duration) time.Time { return last.Add(time.Duration(n)*30*time.Second + jitter) }
	cases := []struct {
		name     string
		interval int
		at       time.Time
		want     bool
	}{
		{"never dispatched", 60, time.Time{}, true},
		{"60s, one tick later", 60, tick(1, 0), false},
		{"60s, two ticks later", 60, tick(2, 0), true},
		{"60s, two ticks later, this tick read the clock sooner", 60, tick(2, -40*time.Millisecond), true},
		{"30s, next tick", 30, tick(1, 0), true},
		{"45s rounds up, not down", 45, tick(1, 0), false},
		{"31s is never run a second early", 31, tick(1, 0), false},
		{"31s, two ticks later", 31, tick(2, 0), true},
		{"45s, two ticks later", 45, tick(2, 0), true},
		{"300s, one tick early", 300, tick(9, 0), false},
		{"300s, on time, this tick read the clock sooner", 300, tick(10, -200*time.Millisecond), true},
	}
	for _, tc := range cases {
		if tc.at.IsZero() {
			if got := checkDue(time.Time{}, last, tc.interval); got != tc.want {
				t.Errorf("%s: checkDue = %v, want %v", tc.name, got, tc.want)
			}
			continue
		}
		if got := checkDue(last, tc.at, tc.interval); got != tc.want {
			t.Errorf("%s: checkDue = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// End to end through the scheduler: a check is dispatched to a live agent, the
// agent answers through OnCheckResult, and later passes dispatch it again
// exactly when its interval comes round. The result arrives well after the
// dispatch (the first pass is back-dated ten minutes), so a cadence anchored on
// the result, as it was, would not dispatch again on any of these passes.
func TestCheckDispatchFollowsTheIntervalAcrossPassesIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st := storetest.NewSchema(t, "check_cadence", url)
	live := hub.New()
	s := New(st, live, nil, nil)
	a, err := st.CreateAgent(ctx, "cadence-agent", "linux", "amd64", "0.14.0", "hash", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := live.Add(a.ID, func() {})
	newCheck := func(name string, interval int) *models.Check {
		t.Helper()
		c, err := st.CreateCheck(ctx, &models.Check{
			Attachments: models.OnAgent(&a.ID), Type: models.CheckPing, Name: name,
			Config: json.RawMessage(`{"host":"127.0.0.1"}`), Enabled: true,
			IntervalSec: interval, TimeoutSec: 10, FailureCount: 2, RecoveryCount: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	sixty, fortyFive := newCheck("every 60s", 60), newCheck("every 45s", 45)

	// pass dispatches at base+offset, answers every dispatch through the
	// scheduler's own result path, and reports which checks were sent.
	base := time.Now().Add(-10 * time.Minute)
	pass := func(offset time.Duration) map[string]bool {
		t.Helper()
		s.dispatchChecks(ctx, a.ID, nil, nil, base.Add(offset))
		sent := map[string]bool{}
		for {
			select {
			case frame := <-ch:
				var env protocol.Envelope
				var msg protocol.RunCheckMsg
				if err := json.Unmarshal(frame, &env); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(env.Data, &msg); err != nil {
					t.Fatal(err)
				}
				sent[msg.CheckID] = true
				if _, err := s.OnCheckResult(ctx, a.ID, protocol.CheckResultMsg{
					CheckID: msg.CheckID, ExecutionID: msg.ExecutionID, Success: true, Output: "ok",
				}); err != nil {
					t.Fatal(err)
				}
			default:
				return sent
			}
		}
	}
	for _, step := range []struct {
		offset         time.Duration
		want60, want45 bool
	}{
		{0, true, true},
		{30 * time.Second, false, false},
		{60*time.Second - 40*time.Millisecond, true, true}, // this pass read the clock a little sooner
		{90 * time.Second, false, false},
		{120 * time.Second, true, true},
		{150 * time.Second, false, false},
	} {
		sent := pass(step.offset)
		if sent[sixty.ID] != step.want60 || sent[fortyFive.ID] != step.want45 {
			t.Fatalf("pass at +%s: sent 60s=%v 45s=%v, want %v %v",
				step.offset, sent[sixty.ID], sent[fortyFive.ID], step.want60, step.want45)
		}
	}
}
