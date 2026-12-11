//go:build !windows && !darwin

package main

// platformBootID is empty on non-macOS Unix platforms; Linux reads
// /proc/sys/kernel/random/boot_id inside rebootStatusUnix.
func platformBootID() string { return "" }
