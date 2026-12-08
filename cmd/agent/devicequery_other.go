//go:build !windows

package main

import (
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/p1ngu/rmm/internal/protocol"
)

func collectRebootStatus() *protocol.RebootStatus {
	r := rebootStatusUnix(runtime.GOOS, readRebootFile, os.Stat)
	if r.BootID == "" {
		if boot := strings.TrimSpace(platformBootID()); boot != "" && len(boot) <= 128 {
			r.BootID = boot
		}
	}
	return r
}

func pendingReboot() (any, string) { return legacyRebootStatus(collectRebootStatus()) }

// Marker/reason files are small regular files. Non-blocking open plus a regular
// file check ensures a FIFO or device node never stalls the heartbeat loop, and
// O_NOFOLLOW on the reboot-required package list prevents symlink disclosure
// while still allowing /etc/os-release to follow its standard symlink.
func readRebootFile(path string) ([]byte, error) {
	flags := os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if path == pendingRebootFile || path == pendingRebootFile+".pkgs" {
		flags |= syscall.O_NOFOLLOW
	}
	return readBoundedRegularFile(path, flags)
}

func readBoundedRegularFile(path string, flags int) ([]byte, error) {
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(file, 2049))
}
