//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadBoundedRegularFileRejectsFIFOAndSymlinksWhenRequested(t *testing.T) {
	dir := t.TempDir()

	// A writerless FIFO must fail immediately instead of hanging telemetryLoop.
	fifoPath := filepath.Join(dir, "reboot-required.pkgs")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if data, err := readBoundedRegularFile(fifoPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW); err == nil {
		t.Fatalf("FIFO read unexpectedly succeeded: %q", data)
	}

	// Regular files succeed, bounded to 2049 bytes.
	targetPath := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(targetPath, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readBoundedRegularFile(targetPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW)
	if err != nil || string(data) != "top-secret\n" {
		t.Fatalf("regular file read: %q %v", data, err)
	}

	// Symlinks are rejected when O_NOFOLLOW is set (reboot-required.pkgs) and
	// allowed when omitted (/etc/os-release).
	linkPath := filepath.Join(dir, "symlink.pkgs")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedRegularFile(linkPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOFOLLOW); err == nil {
		t.Fatal("symlink unexpectedly allowed with O_NOFOLLOW")
	}
	followed, err := readBoundedRegularFile(linkPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC)
	if err != nil || string(followed) != "top-secret\n" {
		t.Fatalf("os-release style symlink failed: %q %v", followed, err)
	}
}
