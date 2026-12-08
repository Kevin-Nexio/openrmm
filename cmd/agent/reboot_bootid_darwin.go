//go:build darwin

package main

import "golang.org/x/sys/unix"

// platformBootID reads macOS's per-boot session UUID without spawning a subprocess.
func platformBootID() string {
	id, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return id
}
