//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
)

// A failed program's error says what it wrote to stderr, not only its exit status.
func TestWithStderr(t *testing.T) {
	_, err := exec.Command("sh", "-c", "echo 'Exception from HRESULT: 0x8024402C' >&2; echo ' second   line' >&2; exit 1").Output()
	got := withStderr(err)
	if got == nil || got.Error() != "exit status 1: Exception from HRESULT: 0x8024402C second line" {
		t.Fatalf("got %v", got)
	}
	var exit *exec.ExitError
	if !errors.As(got, &exit) {
		t.Fatal("the exit error must stay unwrappable")
	}
	_, err = exec.Command("sh", "-c", "exit 3").Output()
	if got := withStderr(err); got.Error() != "exit status 3" {
		t.Fatalf("no stderr: %v", got)
	}
	_, err = exec.Command("sh", "-c", "head -c 2000 /dev/zero | tr '\\0' 'x' >&2; printf END >&2; exit 1").Output()
	if got := withStderr(err).Error(); !strings.HasSuffix(got, "END") || len(got) > len("exit status 1: …")+stderrLimit {
		t.Fatalf("long stderr keeps its end, bounded: %d bytes", len(got))
	}
	if e := errors.New("x"); withStderr(e) != e {
		t.Fatal("other errors pass through")
	}
}
