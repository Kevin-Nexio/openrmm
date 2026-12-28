package main

import (
	"context"
	"encoding/json"
	"math"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
)

func mount(path, fstype string, opts ...string) disk.PartitionStat {
	return disk.PartitionStat{Mountpoint: path, Fstype: fstype, Opts: opts}
}

func keptMounts(goos string, parts []disk.PartitionStat) []string {
	var kept []string
	for _, p := range parts {
		if storageMount(goos, p) {
			kept = append(kept, p.Mountpoint)
		}
	}
	return kept
}

// The mount table of a macOS 15 Mac (as gopsutil reports it: every mount, its
// flags as options), with an external disk, a USB stick, a network share and a
// Time Machine snapshot.
func TestStorageMountOnAMac(t *testing.T) {
	mac := []disk.PartitionStat{
		mount("/", "apfs", "ro", "journaled"), // the sealed system snapshot
		mount("/dev", "devfs", "rw", "nobrowse"),
		mount("/System/Volumes/VM", "apfs", "rw", "noexec", "nobrowse", "journaled", "noatime"),
		mount("/System/Volumes/Preboot", "apfs", "rw", "nobrowse", "journaled"),
		mount("/System/Volumes/Update", "apfs", "rw", "nobrowse", "journaled"),
		mount("/System/Volumes/xarts", "apfs", "rw", "noexec", "nobrowse", "journaled", "noatime"),
		mount("/System/Volumes/iSCPreboot", "apfs", "rw", "nobrowse", "journaled"),
		mount("/System/Volumes/Hardware", "apfs", "rw", "nobrowse", "journaled"),
		mount("/System/Volumes/Data", "apfs", "rw", "nobrowse", "journaled"),
		mount("/System/Volumes/Data/home", "autofs", "rw", "nobrowse", "automounted"),
		// Not flagged nobrowse: left out by its /System path.
		mount("/System/Library/AssetsV2/com_apple_MobileAsset_PKITrustStore/purpose_auto/6dd55b0d06633a00de6f57ccb910a66a5ba2409a.asset/.AssetData", "apfs", "ro", "nosuid", "journaled"),
		mount("/System/Volumes/Update/mnt1", "apfs", "ro", "nobrowse", "journaled"),
		mount("/Volumes/com.apple.TimeMachine.localsnapshots/Backups.backupdb/Mac/2026-12-01-120000/Data", "apfs", "ro", "nobrowse", "journaled"),
		mount("/Volumes/Backup", "apfs", "rw", "journaled"),
		mount("/Volumes/USB", "msdos", "rw", "nosuid", "nodev"),
		mount("/Volumes/BOOTCAMP", "ntfs", "ro", "nosuid", "nodev"),
		mount("/Volumes/Share", "smbfs", "rw", "nosuid", "nodev"),
	}
	want := []string{"/", "/Volumes/Backup", "/Volumes/USB", "/Volumes/BOOTCAMP", "/Volumes/Share"}
	if got := keptMounts("darwin", mac); !slices.Equal(got, want) {
		t.Fatalf("Mac storage = %q, want %q", got, want)
	}
	// The startup disk is listed whatever its flags.
	if !storageMount("darwin", mount("/", "apfs", "ro", "nobrowse")) {
		t.Fatal("/ left out on a Mac")
	}
}

// An Ubuntu desktop: a snap's read-only image for every installed revision.
func TestStorageMountOnLinux(t *testing.T) {
	linux := []disk.PartitionStat{
		mount("/", "ext4", "rw", "relatime"),
		mount("/boot/efi", "vfat", "rw", "relatime"),
		mount("/home", "ext4", "rw", "relatime"),
		mount("/snap/bare/5", "squashfs", "ro", "nodev", "relatime"),
		mount("/snap/firefox/9113", "squashfs", "ro", "nodev", "relatime"),
		mount("/snap/snapd/28332", "SquashFS", "ro", "nodev", "relatime"),
		mount("/media/teste/USB", "exfat", "rw", "nosuid", "nodev"),
		mount("/mnt/iso", "iso9660", "ro", "relatime"), // a mounted medium stays
		mount("/System/data", "xfs", "rw", "nobrowse"), // /System and nobrowse mean nothing off a Mac
	}
	want := []string{"/", "/boot/efi", "/home", "/media/teste/USB", "/mnt/iso", "/System/data"}
	if got := keptMounts("linux", linux); !slices.Equal(got, want) {
		t.Fatalf("Linux storage = %q, want %q", got, want)
	}
}

func TestStorageMountOnWindows(t *testing.T) {
	windows := []disk.PartitionStat{
		mount("C:", "NTFS", "rw", "compress"),
		mount("D:", "NTFS", "rw"),
		mount("E:", "FAT32", "rw"),
		mount("F:", "CDFS", "ro"),
	}
	want := []string{"C:", "D:", "E:", "F:"}
	if got := keptMounts("windows", windows); !slices.Equal(got, want) {
		t.Fatalf("Windows storage = %q, want %q", got, want)
	}
}

func TestInventoryDisksShape(t *testing.T) {
	got := inventoryDisks([]storageVolume{
		{Partition: mount("/", "apfs"), Usage: &disk.UsageStat{Total: 137229197312, UsedPercent: 28.545839561341296}},
		{Partition: mount("/Volumes/USB", "msdos"), Usage: &disk.UsageStat{Total: 512e6, UsedPercent: math.NaN()}},
	})
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("inventory disks must encode: %v", err)
	}
	var disks []map[string]any
	if err := json.Unmarshal(raw, &disks); err != nil {
		t.Fatal(err)
	}
	if len(disks) != 2 || disks[0]["mount"] != "/" || disks[0]["fstype"] != "apfs" || disks[0]["total_bytes"] != float64(137229197312) {
		t.Fatalf("disks = %v", disks)
	}
	if _, ok := disks[0]["used_percent"].(float64); !ok {
		t.Fatalf("a known usage is a number: %v", disks[0])
	}
	if v, ok := disks[1]["used_percent"]; !ok || v != nil {
		t.Fatalf("an unknown usage is null, kept as an unknown reading: %v", disks[1])
	}
	if inventoryDisks(nil) != nil {
		t.Fatal("no volume is no list")
	}
}

// The real collector on the machine running the tests. CI runs it on macOS,
// Ubuntu and Windows.
func TestStorageVolumesOnThisDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	raw, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	vols, err := storageVolumes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d of %d mounts are storage", len(vols), len(raw))
	listed := map[string]bool{}
	for _, v := range vols {
		p := v.Partition
		listed[p.Mountpoint] = true
		if !storageMount(runtime.GOOS, p) || v.Usage == nil || v.Usage.Total == 0 {
			t.Errorf("listed %s (%s, opts %v) is not storage", p.Mountpoint, p.Fstype, p.Opts)
		}
	}
	for _, p := range raw {
		if slices.Contains(nonStorageFS, strings.ToLower(p.Fstype)) && listed[p.Mountpoint] {
			t.Errorf("%s (%s) listed", p.Mountpoint, p.Fstype)
		}
	}
	if runtime.GOOS == "darwin" {
		if !listed["/"] {
			t.Error("a Mac's startup disk is not listed")
		}
		for m := range listed {
			if strings.HasPrefix(m, "/System/") {
				t.Errorf("a Mac's system volume %s is listed", m)
			}
		}
	}
	if runtime.GOOS == "windows" && len(vols) == 0 {
		t.Error("no drive listed on Windows")
	}
}

// The disk device query, the way the server sends it, lists the same volumes
// as the inventory.
func TestDiskDeviceQueryMatchesTheInventory(t *testing.T) {
	code, stdout, stderr := deviceQuery(context.Background(), `{"query":"disk"}`)
	if code != 0 {
		t.Fatalf("disk query exit %d: %s", code, stderr)
	}
	var out struct {
		Query  string `json:"query"`
		OS     string `json:"os"`
		Result struct {
			Volumes []struct {
				Mount   string  `json:"mount"`
				FSType  string  `json:"fstype"`
				TotalGB float64 `json:"total_gb"`
			} `json:"volumes"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("disk query output: %v", err)
	}
	if out.Query != "disk" || out.OS != runtime.GOOS {
		t.Fatalf("disk query = %q on %q", out.Query, out.OS)
	}
	vols, err := storageVolumes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var queried, inventoried []string
	for _, v := range out.Result.Volumes {
		queried = append(queried, v.Mount)
		if slices.Contains(nonStorageFS, strings.ToLower(v.FSType)) {
			t.Errorf("disk query lists %s (%s)", v.Mount, v.FSType)
		}
	}
	for _, d := range inventoryDisks(vols) {
		inventoried = append(inventoried, d["mount"].(string))
	}
	if !slices.Equal(queried, inventoried) {
		t.Fatalf("disk query volumes %q, inventory disks %q", queried, inventoried)
	}
}

// The whole Linux inventory, as sent to the server: quick on Linux only
// (macOS's system_profiler is not).
func TestCollectInventoryOnLinuxListsOnlyStorage(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the Linux collector")
	}
	var inv struct {
		Disks []struct {
			Mount      string  `json:"mount"`
			FSType     string  `json:"fstype"`
			TotalBytes float64 `json:"total_bytes"`
		} `json:"disks"`
	}
	if err := json.Unmarshal(collectInventory(), &inv); err != nil {
		t.Fatal(err)
	}
	for _, d := range inv.Disks {
		if slices.Contains(nonStorageFS, strings.ToLower(d.FSType)) || d.TotalBytes == 0 {
			t.Errorf("inventory lists %s (%s, %v bytes)", d.Mount, d.FSType, d.TotalBytes)
		}
	}
}
