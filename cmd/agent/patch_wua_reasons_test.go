package main

import (
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

// The install script says why each update failed: refused by the installer, no
// longer offered, or a feature update nobody approved.
func TestInstallScriptGivesEachUpdateItsReason(t *testing.T) {
	ids := []string{"KB5050001", "KB5050002", "KB5050006", "KB5050007", "KB0000001"}
	results, reboot := runFakeInstall(t, "", ids, false)
	got := map[string]string{}
	for _, r := range results {
		// Only the installed one asks for a restart.
		if ok := r.Identifier == "KB5050001"; r.Success != ok || r.RebootRequired != ok {
			t.Errorf("%s: %+v", r.Identifier, r)
		}
		got[r.Identifier] = r.Error
	}
	if len(results) != len(ids) || !reboot {
		t.Fatalf("results = %+v, reboot %v", results, reboot)
	}
	if got["KB5050001"] != "" || got["KB5050002"] != wuaUpgradeRefused {
		t.Errorf("errors = %q", got)
	}
	if want := "wua install: Failed (result 4, hresult 0x80240022); download: Succeeded (result 2, hresult 0x00000000)"; got["KB5050006"] != want {
		t.Errorf("failed update = %q, want %q", got["KB5050006"], want)
	}
	if want := "wua download: Failed (result 4, hresult 0x80240017)"; got["KB5050007"] != want {
		t.Errorf("an update that did not download = %q, want %q", got["KB5050007"], want)
	}
	if !strings.HasPrefix(got["KB0000001"], "not offered: ") {
		t.Errorf("an update that is not offered = %q", got["KB0000001"])
	}
}

// Only an update that is going to be installed has its licence terms accepted.
func TestInstallScriptAcceptsLicenceTerms(t *testing.T) {
	results, _ := runFakeInstall(t, "$needTerms = $true", []string{"KB5050002"}, true)
	if len(results) != 1 || !results[0].Success {
		t.Fatalf("an approved feature update = %+v", results)
	}
	// Accepting would throw, so the refusal shows that nothing was accepted.
	results, _ = runFakeInstall(t, "$termsError = $true", []string{"KB5050002"}, false)
	if len(results) != 1 || results[0].Success || results[0].Error != wuaUpgradeRefused {
		t.Fatalf("a feature update nobody approved = %+v", results)
	}
	// Terms that cannot be accepted fail that update alone.
	results, _ = runFakeInstall(t, "$termsError = $true", []string{"KB5050002", "KB5050001"}, true)
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	for _, r := range results {
		if r.Success != (r.Identifier == "KB5050001") || (!r.Success && !strings.HasPrefix(r.Error, "wua licence terms failed (hresult 0x80240022): ")) {
			t.Errorf("%s: %+v", r.Identifier, r)
		}
	}
}

// Nothing downloaded: the download's reason is kept.
func TestInstallScriptWithNothingDownloaded(t *testing.T) {
	results, reboot := runFakeInstall(t, "", []string{"KB5050007"}, false)
	if reboot || len(results) != 1 || results[0].Error != "wua download: Failed (result 4, hresult 0x80240017)" {
		t.Fatalf("results = %+v, reboot %v", results, reboot)
	}
}

// The stderr added to an error is one line of valid text without control
// characters, cut between characters.
func TestWithStderrCleansTheText(t *testing.T) {
	got := withStderr(&exec.ExitError{Stderr: []byte("\x1b[31mfalha\x00 na\r\n  instalação")}).Error()
	if !strings.HasSuffix(got, ": [31mfalha na instalação") {
		t.Fatalf("got %q", got)
	}
	got = withStderr(&exec.ExitError{Stderr: []byte(strings.Repeat("ã", stderrLimit) + "x")}).Error()
	if !utf8.ValidString(got) || !strings.HasSuffix(got, "ãx") || len(got) > stderrLimit+40 {
		t.Fatalf("long stderr: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// A search that throws fails every requested update with the stage and the
// HResult of the original exception.
func TestInstallScriptReportsAnException(t *testing.T) {
	results, _ := runFakeInstall(t, "$searchError = $true", []string{"KB5050001", "KB0000001"}, false)
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	for _, r := range results {
		if r.Success || !strings.HasPrefix(r.Error, "wua search failed (hresult 0x8024402C): ") {
			t.Errorf("%s: %+v", r.Identifier, r)
		}
	}
}
