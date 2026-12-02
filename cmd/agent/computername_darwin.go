//go:build darwin

package main

import (
	"context"
	"os/exec"
	"time"

	"github.com/p1ngu/rmm/internal/models"
)

// computerName is the Computer Name set on this Mac (System Settings →
// General → Sharing), sent with the hostname at registration. On some
// networks a Mac's hostname is a name the network gives it (reported:
// imac.localdomain on a UniFi network), and an administrator may have the
// console name Macs by this instead
// (devices.macos_name). Empty if it cannot be read: the hostname is then the
// only name, as with an older agent.
func computerName() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--get", "ComputerName").Output()
	if err != nil {
		return ""
	}
	return models.CleanComputerName(string(out))
}
