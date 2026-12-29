package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/protocol"
)

func TestDockerSnapshotPersistenceAndPagination(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	s := newMigrationTestStore(t, url)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAgent(ctx, "docker-host", "linux", "amd64", "test", "hash", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := s.DockerInventory(ctx, a.ID)
	if err != nil || initial.Status != "unknown" || !initial.Stale || initial.LastAttemptAt != nil {
		t.Fatalf("legacy: %+v %v", initial, err)
	}
	report := protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: []protocol.DockerContainer{{ID: strings.Repeat("a", 64), Name: "web", Image: "image:web", State: "running", Health: "healthy"}, {ID: strings.Repeat("b", 64), Name: "db", Image: "image:db", State: "exited", Health: "none"}}}
	if err = s.RecordDockerSnapshot(ctx, a.ID, report); err != nil {
		t.Fatal(err)
	}
	good, err := s.DockerInventory(ctx, a.ID)
	if err != nil || good.LastSuccessAt == nil || len(good.Containers) != 2 {
		t.Fatalf("good: %+v %v", good, err)
	}
	w, err := s.CreateAgent(ctx, "windows-host", "windows", "amd64", "test", "hash-w", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RecordDockerSnapshot(ctx, w.ID, report); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a Windows device reported Linux containers: %v", err)
	}
	success := *good.LastSuccessAt
	if err = s.RecordDockerSnapshot(ctx, a.ID, protocol.DockerSnapshot{Status: protocol.DockerUnavailable, ErrorCode: "engine_unavailable"}); err != nil {
		t.Fatal(err)
	}
	failed, err := s.DockerInventory(ctx, a.ID)
	if err != nil || len(failed.Containers) != 2 || !failed.LastSuccessAt.Equal(success) || !failed.Stale {
		t.Fatalf("failed collection discarded history: %+v %v", failed, err)
	}
	fleet, err := s.DockerFleet(ctx, ReportFilter{}, DockerFilter{Limit: 1, Offset: 1})
	if err != nil || fleet.Total != 2 || len(fleet.Containers) != 1 || len(fleet.Hosts) != 1 {
		t.Fatalf("paged: %+v %v", fleet, err)
	}
	filtered, err := s.DockerFleet(ctx, ReportFilter{}, DockerFilter{Limit: 10, State: "running", Health: "healthy", Query: "web"})
	if err != nil || filtered.Total != 1 || filtered.Containers[0].Name != "web" {
		t.Fatalf("filtered: %+v %v", filtered, err)
	}
	if err = s.RecordDockerSnapshot(ctx, a.ID, protocol.DockerSnapshot{Status: protocol.DockerAvailable}); err != nil {
		t.Fatal(err)
	}
	empty, err := s.DockerInventory(ctx, a.ID)
	if err != nil || len(empty.Containers) != 0 {
		t.Fatalf("successful empty retained removed containers: %+v %v", empty, err)
	}
	// Collection turned off on the device itself: what it had reported goes too.
	if err = s.RecordDockerSnapshot(ctx, a.ID, report); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordDockerSnapshot(ctx, a.ID, protocol.DockerSnapshot{Status: protocol.DockerUnsupported, ErrorCode: "disabled"}); err != nil {
		t.Fatal(err)
	}
	if off, err := s.DockerInventory(ctx, a.ID); err != nil || len(off.Containers) != 0 || off.LastSuccessAt != nil || off.ErrorCode != "disabled" {
		t.Fatalf("a device that opted out keeps its containers: %+v %v", off, err)
	}
	if _, err = s.pool.Exec(ctx, `UPDATE agents SET revoked_at=now() WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	if err = s.RecordDockerSnapshot(ctx, a.ID, report); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked report accepted: %v", err)
	}
	if _, err = s.pool.Exec(ctx, `DELETE FROM agents WHERE id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = s.pool.QueryRow(ctx, `SELECT count(*) FROM docker_inventory WHERE agent_id=$1`, a.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("cascade: %d %v", n, err)
	}
}

// The fleet lists the devices where Docker was found, those with a problem
// first, and searches text as it was typed.
func TestDockerFleetHostsAndSearch(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	s := newMigrationTestStore(t, url)
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	container := func(id, name, project string) protocol.DockerContainer {
		return protocol.DockerContainer{ID: strings.Repeat(id, 64), Name: name, Image: "image:1", State: "running", Health: "none", ComposeProject: project}
	}
	host := func(name string, snapshots ...protocol.DockerSnapshot) {
		t.Helper()
		a, err := s.CreateAgent(ctx, name, "linux", "amd64", "test", "hash-"+name, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.SetAgentStatus(ctx, a.ID, "online"); err != nil {
			t.Fatal(err)
		}
		for _, snapshot := range snapshots {
			if err = s.RecordDockerSnapshot(ctx, a.ID, snapshot); err != nil {
				t.Fatal(err)
			}
		}
	}
	absent := protocol.DockerSnapshot{Status: protocol.DockerNotInstalled, ErrorCode: "cli_missing"}
	host("a-fresh", protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: []protocol.DockerContainer{container("a", "my_app", "shop"), container("b", "my-app", "")}})
	host("b-without", absent)
	host("c-silent")
	host("d-optout", protocol.DockerSnapshot{Status: protocol.DockerUnsupported, ErrorCode: "disabled"})
	host("y-removed", protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: []protocol.DockerContainer{container("c", "old", "")}}, absent)
	host("z-down", protocol.DockerSnapshot{Status: protocol.DockerUnavailable, ErrorCode: "engine_unavailable"})

	fleet, err := s.DockerFleet(ctx, ReportFilter{}, DockerFilter{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range fleet.Hosts {
		names = append(names, h.Hostname)
	}
	if strings.Join(names, " ") != "y-removed z-down a-fresh" || fleet.HostsTotal != 3 || fleet.Total != 3 {
		t.Fatalf("hosts %v of %d, %d containers", names, fleet.HostsTotal, fleet.Total)
	}
	for query, want := range map[string]int64{"my_app": 1, "MY": 2, "%": 0, "shop": 1, "z-down": 0, "Y-REMOVED": 1} {
		found, err := s.DockerFleet(ctx, ReportFilter{}, DockerFilter{Query: query})
		if err != nil || found.Total != want {
			t.Fatalf("search %q: %+v %v, want %d", query, found, err, want)
		}
	}
	if err = s.ClearDockerInventory(ctx); err != nil {
		t.Fatal(err)
	}
	if fleet, err = s.DockerFleet(ctx, ReportFilter{}, DockerFilter{}); err != nil || len(fleet.Hosts) != 0 || fleet.HostsTotal != 0 || fleet.Total != 0 {
		t.Fatalf("after clearing: %+v %v", fleet, err)
	}
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		if value != "" {
			if err = s.UpsertAppSetting(ctx, DockerMonitoringSetting, value, false); err != nil {
				t.Fatal(err)
			}
		} else if err = s.DeleteAppSetting(ctx, DockerMonitoringSetting); err != nil {
			t.Fatal(err)
		}
		if on, err := s.DockerMonitoringEnabled(ctx); err != nil || on != want {
			t.Fatalf("setting %q: %v %v", value, on, err)
		}
	}
}

func TestDockerFreshnessUsesServerReceiptAndAgentPresence(t *testing.T) {
	now := time.Now()
	fresh, old := now.Add(-30*time.Second), now.Add(-91*time.Second)
	for _, tc := range []struct {
		name, status, presence string
		success                *time.Time
		stale                  bool
	}{
		{"fresh", protocol.DockerAvailable, "online", &fresh, false},
		{"aged", protocol.DockerAvailable, "online", &old, true},
		{"offline", protocol.DockerAvailable, "offline", &fresh, true},
		{"failed", protocol.DockerUnavailable, "online", &fresh, true},
		{"legacy", "unknown", "online", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DockerInventory{Status: tc.status, AgentStatus: tc.presence, LastSuccessAt: tc.success}
			d.freshness(now)
			if d.Stale != tc.stale {
				t.Fatalf("stale=%v want %v", d.Stale, tc.stale)
			}
		})
	}
}
