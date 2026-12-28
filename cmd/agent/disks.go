package main

import (
	"context"
	"runtime"
	"slices"
	"strings"

	"github.com/shirou/gopsutil/v3/disk"
)

// nonStorageFS are file systems a device mounts that hold no space a person
// could use or run out of: devfs (/dev) and autofs (automount points) on a
// Mac, and squashfs, the read-only image of every installed snap revision on
// Linux (/snap/<name>/<revision>), always 100% full.
var nonStorageFS = []string{"devfs", "autofs", "squashfs"}

// storageMount reports whether a mount is storage worth listing, from what the
// mount table says alone, before its usage is read. gopsutil leaves these in:
// on Linux it drops only "nodev" file systems, and squashfs sits on a loop
// device; on a Mac it lists every mount whatever it is asked.
//
// On a Mac, the system's own APFS volumes (/System/Volumes/Preboot, VM,
// Update, Data, asset volumes under /System/Library, Time Machine snapshots)
// carry MNT_DONTBROWSE ("nobrowse"), which is how Finder hides them; they
// share the startup disk's space and repeat its numbers. The startup disk is
// listed once, as "/", and external disks under /Volumes stay.
func storageMount(goos string, p disk.PartitionStat) bool {
	if slices.Contains(nonStorageFS, strings.ToLower(p.Fstype)) {
		return false
	}
	if goos == "darwin" && p.Mountpoint != "/" {
		if slices.Contains(p.Opts, "nobrowse") || strings.HasPrefix(p.Mountpoint, "/System/") {
			return false
		}
	}
	return true
}

// storageVolume is one listed mount and its usage.
type storageVolume struct {
	Partition disk.PartitionStat
	Usage     *disk.UsageStat
}

// inventoryDisks is the inventory's "disks": one entry per storage volume.
func inventoryDisks(vols []storageVolume) []map[string]any {
	var disks []map[string]any
	for _, v := range vols {
		disks = append(disks, map[string]any{
			"mount":        v.Partition.Mountpoint,
			"fstype":       v.Partition.Fstype,
			"total_bytes":  v.Usage.Total,
			"used_percent": inventoryPercent(v.Usage.UsedPercent),
		})
	}
	return disks
}

// storageVolumes lists the device's storage: the inventory and the disk device
// query report the same volumes. A mount whose usage cannot be read, or that
// has no size, is left out. Usage is read only for mounts storageMount keeps,
// so an automount point is never touched.
func storageVolumes(ctx context.Context) ([]storageVolume, error) {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil, err
	}
	var out []storageVolume
	for _, p := range parts {
		if !storageMount(runtime.GOOS, p) {
			continue
		}
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || u == nil || u.Total == 0 {
			continue
		}
		out = append(out, storageVolume{Partition: p, Usage: u})
	}
	return out, nil
}
