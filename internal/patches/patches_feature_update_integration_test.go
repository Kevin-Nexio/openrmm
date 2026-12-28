package patches

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
)

// approvedWindowsPatches is a Windows agent with a cumulative update
// (KB5050001) and a feature update (KB5050002), both approved by a person.
func approvedWindowsPatches(t *testing.T) (context.Context, *store.Store, *models.Agent) {
	t.Helper()
	databaseURL := os.Getenv("RMM_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	st := newPatchTestStore(t, databaseURL)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	agent, err := st.CreateAgent(ctx, "win-agent", "windows", "amd64", "1.0.0", "token", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPatchReport(ctx, agent.ID, &protocol.PatchReportMsg{
		OS: "windows",
		Patches: []protocol.PatchItem{
			{Identifier: "KB5050001", Title: "Cumulative update", Classification: protocol.PatchSecurity},
			{Identifier: "KB5050002", Title: "Windows 11, version 25H2", Classification: protocol.PatchUpgrade},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListAgentPatches(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if _, err := st.SetApproval(ctx, row.PatchID, models.ScopeAgent, agent.ID, "approve", "manual", "operator"); err != nil {
			t.Fatal(err)
		}
	}
	return ctx, st, agent
}

// An approved Windows feature update goes in an install request of its own,
// after the other patches and marked, so the agent allows it longer.
func TestDispatchInstallSendsFeatureUpdatesApart(t *testing.T) {
	ctx, st, agent := approvedWindowsPatches(t)
	liveHub := hub.New()
	svc := New(st, liveHub)
	outbound := liveHub.Add(agent.ID, nil)
	if err := svc.DispatchInstall(ctx, agent.ID, nil); err != nil {
		t.Fatalf("DispatchInstall: %v", err)
	}
	var got []protocol.PatchInstallMsg
	for len(got) < 2 {
		select {
		case raw := <-outbound:
			var envelope protocol.Envelope
			if err := json.Unmarshal(raw, &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Type != protocol.MsgPatchInstall {
				t.Fatalf("frame type = %q", envelope.Type)
			}
			var install protocol.PatchInstallMsg
			if err := json.Unmarshal(envelope.Data, &install); err != nil {
				t.Fatal(err)
			}
			got = append(got, install)
		case <-time.After(time.Second):
			t.Fatalf("received %d install requests, want 2: %+v", len(got), got)
		}
	}
	if got[0].FeatureUpdates || len(got[0].Identifiers) != 1 || got[0].Identifiers[0] != "KB5050001" {
		t.Fatalf("first request = %+v, want the cumulative update", got[0])
	}
	if !got[1].FeatureUpdates || len(got[1].Identifiers) != 1 || got[1].Identifiers[0] != "KB5050002" {
		t.Fatalf("second request = %+v, want the feature update, marked", got[1])
	}
	if got[0].RequestID == got[1].RequestID {
		t.Fatal("the two requests share an ID")
	}
	assertPatchStatus(t, st, ctx, agent.ID, "KB5050001", models.PatchStatusInstalling)
	assertPatchStatus(t, st, ctx, agent.ID, "KB5050002", models.PatchStatusInstalling)
}

// When only the feature updates cannot be queued, the other patches are on
// their way: the dispatch succeeds and the feature updates stay approved.
func TestDispatchInstallKeepsUnsentFeatureUpdatesApprovedIntegration(t *testing.T) {
	ctx, st, agent := approvedWindowsPatches(t)
	liveHub := hub.New()
	outbound := liveHub.Add(agent.ID, nil)
	for len(outbound) < cap(outbound)-1 { // room for one more frame
		if err := liveHub.Enqueue(agent.ID, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if err := New(st, liveHub).DispatchInstall(ctx, agent.ID, nil); err != nil {
		t.Fatalf("DispatchInstall: %v", err)
	}
	assertPatchStatus(t, st, ctx, agent.ID, "KB5050001", models.PatchStatusInstalling)
	assertPatchStatus(t, st, ctx, agent.ID, "KB5050002", models.PatchStatusApproved)
}
