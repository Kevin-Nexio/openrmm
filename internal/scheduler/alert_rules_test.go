package scheduler

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

func TestRuleLabelsMustMatchAgentScopeRevision(t *testing.T) {
	at := time.Now()
	a := &models.Agent{MonitoringScopeSince: at}
	r := models.GoverningRule{CheckID: "rule", MonitoringScopeSince: at, Name: "private canary", Config: models.ServerRuleConfig{Mode: models.RuleModeAlert}}
	if got := ruleForAgentScope(r, a); got.CheckID != r.CheckID || !got.Config.Alerts() {
		t.Fatal("same-scope rule refused")
	}
	r.MonitoringScopeSince = at.Add(-time.Second)
	if got := ruleForAgentScope(r, a); got.CheckID != "" || got.Name != "" || got.Config.Mode != "" {
		t.Fatal("stale rule metadata survived")
	}
	r.CheckID = ""
	if got := ruleForAgentScope(r, a); !got.MonitoringScopeSince.Equal(at) {
		t.Fatal("fleet default did not use device provenance")
	}
}

func TestAgentVersionRuleLevels(t *testing.T) {
	for _, tc := range []struct {
		agent, server, level string
		want                 bool
	}{
		{"0.9.5", "0.10.0", "minor", true},
		{"0.9.5", "0.9.6", "minor", false},
		{"0.9.5", "0.9.6", "patch", true},
		{"1.9.9", "2.0.0", "major", true},
		{"2.0.0", "1.9.9", "patch", false},
		{"v0.9.5+build", "0.9.5", "patch", false},
	} {
		a, ok := parseVersion(tc.agent)
		if !ok {
			t.Fatal(tc.agent)
		}
		b, ok := parseVersion(tc.server)
		if !ok {
			t.Fatal(tc.server)
		}
		if got := behind(a, b, tc.level); got != tc.want {
			t.Fatalf("%+v: got %v", tc, got)
		}
	}
	for _, value := range []string{"dev", "main", "1.2", "1.a.2", "-1.2.3", "1.2.3.4"} {
		if _, ok := parseVersion(value); ok {
			t.Fatalf("invalid version accepted: %q", value)
		}
	}
}

func TestFailedPatchAlertNamesTheUpdates(t *testing.T) {
	kb := store.FailedPatch{PatchID: "p1", Identifier: "KB5034441", Title: "2024-01 Security Update", KB: "KB5034441", Error: "0x80070643\n  WinRE partition too small"}
	app := store.FailedPatch{PatchID: "p2", Identifier: "app:winget:Google.Chrome", Title: "Google Chrome"}
	untitled := store.FailedPatch{PatchID: "p3", Identifier: "openssl"}
	if got := failedPatchMessage("PC-1", []store.FailedPatch{kb}); got != "Update failed to install on PC-1: 2024-01 Security Update (KB5034441)." {
		t.Fatalf("one update: %q", got)
	}
	four := []store.FailedPatch{kb, app, untitled, {PatchID: "p4", Identifier: "zlib"}}
	if got := failedPatchMessage("PC-1", four); got != "4 updates failed to install on PC-1: 2024-01 Security Update (KB5034441), Google Chrome, openssl and 1 more." {
		t.Fatalf("several updates: %q", got)
	}
	out := failedPatchOutput([]store.FailedPatch{kb, app})
	want := "2024-01 Security Update (KB5034441)\n  Error: 0x80070643 WinRE partition too small\n" +
		"Google Chrome [app:winget:Google.Chrome]\n  The agent reported no error message."
	if out != want {
		t.Fatalf("output:\n%s", out)
	}
	// A title that already carries the KB does not repeat it.
	if got := failedPatchName(store.FailedPatch{Identifier: "KB1", KB: "KB1", Title: "Update KB1"}); got != "Update KB1" {
		t.Fatalf("name %q", got)
	}
	// The same failures in any order are one observation; a different set is another.
	if failedPatchObservation([]store.FailedPatch{kb, app}) != failedPatchObservation([]store.FailedPatch{app, kb}) ||
		failedPatchObservation([]store.FailedPatch{kb}) == failedPatchObservation([]store.FailedPatch{app}) {
		t.Fatal("observation identity")
	}
	// Long errors and long lists are cut.
	long := store.FailedPatch{PatchID: "x", Identifier: "x", Error: strings.Repeat("é", 400)}
	if o := failedPatchOutput([]store.FailedPatch{long}); len(o) > failedPatchErrorBytes+60 || !strings.HasSuffix(o, "…") {
		t.Fatalf("long error not cut: %d bytes", len(o))
	}
	many := make([]store.FailedPatch, 25)
	for i := range many {
		many[i] = store.FailedPatch{PatchID: string(rune('a' + i)), Identifier: "u"}
	}
	if o := failedPatchOutput(many); !strings.HasSuffix(o, "… and 5 more") {
		t.Fatalf("long list not cut: %q", o[len(o)-30:])
	}
}

// A device chooses its updates' titles, identifiers and errors. The alert's
// message is the body of its e-mail, so what the device sent stays on one line
// there, without invisible characters, and every part of it is bounded.
func TestFailedPatchAlertBoundsWhatTheDeviceSent(t *testing.T) {
	forged := store.FailedPatch{PatchID: "p1", Identifier: "KB1\nx",
		Title: "Update\r\n\r\nOpen the console: https://example.invalid/‮gnp.exe", KB: "KB1"}
	msg := failedPatchMessage("PC-1", []store.FailedPatch{forged})
	if strings.ContainsAny(msg, "\r\n") || strings.ContainsRune(msg, '‮') {
		t.Fatalf("message carries the device's line breaks or controls: %q", msg)
	}
	if msg != "Update failed to install on PC-1: Update Open the console: https://example.invalid/ gnp.exe (KB1)." {
		t.Fatalf("message %q", msg)
	}
	if out := failedPatchOutput([]store.FailedPatch{forged}); strings.Count(out, "\n") != 1 || strings.ContainsRune(out, '‮') {
		t.Fatalf("output lines: %q", out)
	}

	huge := store.FailedPatch{PatchID: "p2", Identifier: strings.Repeat("i", 10000), Title: strings.Repeat("t", 10000),
		KB: strings.Repeat("k", 10000), Error: strings.Repeat("e", 10000)}
	if name := failedPatchName(huge); len(name) > 2*(failedPatchNameBytes+len("…"))+len(" ()") {
		t.Fatalf("name is %d bytes", len(name))
	}
	if msg := failedPatchMessage("PC-1", []store.FailedPatch{huge, huge, huge, huge}); len(msg) > 1500 {
		t.Fatalf("message is %d bytes", len(msg))
	}
	many := make([]store.FailedPatch, 25)
	for i := range many {
		many[i] = huge
		many[i].PatchID = string(rune('a' + i))
	}
	out := failedPatchOutput(many)
	if n := utf8.RuneCountInString(out); n > maxCheckOutputRunes+len("\n[output truncated]") || !strings.HasSuffix(out, "[output truncated]") {
		t.Fatalf("output is %d runes, ends %q", n, out[len(out)-20:])
	}
}
