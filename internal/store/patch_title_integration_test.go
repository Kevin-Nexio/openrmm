package store_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store/storetest"
)

// A macOS update reported with softwareupdate's whole detail line as its title
// is stored under its name, and a title stored that way earlier is replaced
// even by a report that may not otherwise overwrite titles.
func TestDarwinPatchTitlesAreTidiedIntegration(t *testing.T) {
	dsn := os.Getenv("RMM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	// A prefix of its own, so the lookup below finds this test's schema and
	// not one another run left behind.
	prefix := "darwin_titles_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	st := storetest.NewSchema(t, prefix, dsn)
	a, err := st.CreateAgent(ctx, "mac", "darwin", "arm64", "0.14.0", "token", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := "Title: macOS 27.2.1, Version: 27.2.1, Size: 6069131KiB, Recommended: YES, Action: restart,"
	report := func(t *testing.T, title string, authoritative bool) {
		t.Helper()
		rep := &protocol.PatchReportMsg{OS: "darwin", Patches: []protocol.PatchItem{{Identifier: "macOS 27.2.1-26B131", Title: title}}}
		if authoritative {
			id := uuid.NewString()
			if err := st.ReservePatchScan(ctx, a.ID, id, false); err != nil {
				t.Fatal(err)
			}
			rep.RequestID, rep.ScanMode = id, protocol.PatchScanNative
		}
		if err := st.UpsertPatchReport(ctx, a.ID, rep); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(t *testing.T) (string, string) {
		t.Helper()
		patches, err := st.ListAgentPatches(ctx, a.ID)
		if err != nil || len(patches) != 1 {
			t.Fatalf("patches = %+v, %v", patches, err)
		}
		return patches[0].Title, patches[0].AvailableVer
	}

	report(t, raw, true)
	if title, version := stored(t); title != "macOS 27.2.1" || version != "27.2.1" {
		t.Fatalf("stored %q / %q", title, version)
	}

	// A title stored whole by an older server is replaced by the next report,
	// legacy or not. Simulate one by writing it back directly.
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var schema string
	if err := db.QueryRow(ctx, `SELECT nspname FROM pg_namespace WHERE nspname LIKE $1`, prefix+"_%").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	tag, err := db.Exec(ctx, `UPDATE `+pgx.Identifier{schema, "patches"}.Sanitize()+` SET title=$1 WHERE os='darwin'`, raw)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("stored the raw title on %d rows, want 1", tag.RowsAffected())
	}
	if title, _ := stored(t); title != raw {
		t.Fatalf("raw title not in place: %q", title)
	}
	report(t, raw, false)
	if title, _ := stored(t); title != "macOS 27.2.1" {
		t.Fatalf("legacy report kept %q", title)
	}

	// A legacy report still does not overwrite a tidy title with another.
	report(t, "Something else", false)
	if title, _ := stored(t); title != "macOS 27.2.1" {
		t.Fatalf("legacy report replaced a tidy title: %q", title)
	}
}
