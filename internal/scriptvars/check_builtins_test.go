package scriptvars

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOneLineKeepsDeviceTextToOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"Spooler: stopped":                    "Spooler: stopped",
		"  line one\r\nline two\n\n\tthree  ": "line one line two three",
		"nul\x00byte":                         "nul byte",
		"bidi‮override and zero​width":        "bidi override and zero width",
		"para graph line sep":                 "para graph line sep",
		"bad utf8 \xff\xfe here":              "bad utf8 here",
		"":                                    "",
		"\r\n\t ":                             "",
	} {
		if got := OneLine(in, 100); got != want {
			t.Errorf("OneLine(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("é", 50) + "\n" + strings.Repeat("x", 50)
	got := OneLine(long, 60)
	if utf8.RuneCountInString(got) > 60 || !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("OneLine(long, 60) = %q (%d characters)", got, utf8.RuneCountInString(got))
	}
}

// Every RMM_CHECK_* value is one the agent accepts as a variable value, and
// none of the names is one a user may define.
func TestCheckBuiltinsAreValidVariables(t *testing.T) {
	vars := CheckBuiltins(CheckRun{CheckID: "c1", CheckName: "Spooler\nrunning", CheckType: "windows_service",
		CheckStatus: "failing", CheckOutput: strings.Repeat("line\r\n", 1000), AlertID: "a1"})
	if len(vars) != 6 {
		t.Fatalf("vars = %v", vars)
	}
	for name, value := range vars {
		if err := ValidValue(false, value); err != nil && value != "" {
			t.Errorf("%s = %q: %v", name, value, err)
		}
		if ValidUserName(name) == nil {
			t.Errorf("a user may define %s", name)
		}
	}
	if n := utf8.RuneCountInString(vars[BuiltinCheckOutput]); n > MaxCheckOutputVar {
		t.Fatalf("output is %d characters, want at most %d", n, MaxCheckOutputVar)
	}
	if vars[BuiltinCheckName] != "Spooler running" || vars[BuiltinCheckStatus] != "failing" {
		t.Fatalf("vars = %v", vars)
	}
}
