package models

import (
	"strings"
	"testing"
)

func TestShownHostname(t *testing.T) {
	const network, computer = "imac.localdomain", "Front Desk iMac"
	for _, tc := range []struct {
		source, os, computerName, want string
	}{
		{MacOSNameHostname, "darwin", computer, network},      // the default keeps today's name
		{MacOSNameComputerName, "darwin", computer, computer}, // the option names a Mac by its Computer Name
		{MacOSNameComputerName, "macos", computer, computer},  // however the OS is spelled
		{MacOSNameComputerName, "darwin", "", network},        // an older agent reports none
		{MacOSNameComputerName, "windows", computer, network}, // only Macs are renamed
		{MacOSNameComputerName, "linux", computer, network},
		{"", "darwin", computer, network}, // unset behaves as the default
		{"something-else", "darwin", computer, network},
	} {
		if got := ShownHostname(tc.source, tc.os, network, tc.computerName); got != tc.want {
			t.Errorf("ShownHostname(%q, %q, %q, %q) = %q, want %q", tc.source, tc.os, network, tc.computerName, got, tc.want)
		}
	}
}

func TestValidMacOSNameSource(t *testing.T) {
	for _, ok := range []string{MacOSNameHostname, MacOSNameComputerName} {
		if !ValidMacOSNameSource(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "Hostname", "computername", "local_hostname"} {
		if ValidMacOSNameSource(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCleanComputerName(t *testing.T) {
	for in, want := range map[string]string{
		"Front Desk iMac":        "Front Desk iMac",
		"  Reception’s iMac \n":  "Reception’s iMac",
		"evil\x1b[31mred\x07":    "evil[31mred",
		"tab\there":              "tabhere",
		"\xff\xfeinvalid":        "invalid",
		"":                       "",
		strings.Repeat("a", 300): strings.Repeat("a", 255),
		strings.Repeat("é", 300): strings.Repeat("é", 255),
		// Invisible formatting and separators could disguise a name shown in
		// the console and in job approvals; accents and a typographic
		// apostrophe stay.
		"Front\u202eDesk":      "FrontDesk",       // right-to-left override
		"\u2066Lab\u2069 iMac": "Lab iMac",        // bidi isolates
		"Zero\u200bWidth":      "ZeroWidth",       // zero-width space
		"\ufeffBOM iMac":       "BOM iMac",        // byte order mark
		"Line\u2028Break":      "LineBreak",       // line separator
		"Para\u2029Break":      "ParaBreak",       // paragraph separator
		"Recepção’s iMac":      "Recepção’s iMac", // a legitimate name
	} {
		if got := CleanComputerName(in); got != want {
			t.Errorf("CleanComputerName(%q) = %q, want %q", in, got, want)
		}
	}
}
