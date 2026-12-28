package models

import "testing"

func TestInstallsOSVersion(t *testing.T) {
	for _, c := range []struct {
		name  string
		patch Patch
		want  bool
	}{
		{"Windows feature update", Patch{OS: "windows", Identifier: "KB5143579", Classification: PatchClassUpgrade}, true},
		{"Windows cumulative update", Patch{OS: "windows", Identifier: "KB5072033", Classification: PatchClassSecurity}, false},
		{"macOS", Patch{OS: "darwin", Identifier: "macOS Tahoe 26.7.5-25G450", Classification: PatchClassOther}, true},
		{"Safari", Patch{OS: "darwin", Identifier: "Safari26.7SequoiaAuto-26.7", Classification: PatchClassOther}, false},
		{"Command Line Tools", Patch{OS: "darwin", Identifier: "Command Line Tools for Xcode-26.7", Classification: PatchClassOther}, false},
		{"Linux package", Patch{OS: "linux", Identifier: "macOS theme", Classification: PatchClassOther}, false},
	} {
		if got := c.patch.InstallsOSVersion(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
