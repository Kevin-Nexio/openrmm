package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/protocol"
)

func TestIsolatedAptScan(t *testing.T) {
	parent := t.TempDir()
	var calls [][]string
	var dir string
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "apt-get" {
			t.Fatalf("command %s", name)
		}
		calls = append(calls, append([]string{}, args...))
		if len(calls) == 1 {
			if args[0] != "-c" {
				t.Fatalf("config must load after normal config: %v", args)
			}
			dir = filepath.Dir(args[1])
			for _, p := range []string{dir, filepath.Join(dir, "lists")} {
				info, err := os.Stat(p)
				if err != nil || !info.IsDir() {
					t.Fatalf("catalog directory %s: %v", p, err)
				}
				// APT runs only on Linux; Windows reports no Unix mode bits.
				if runtime.GOOS != "windows" && info.Mode().Perm() != 0755 {
					t.Fatalf("_apt permissions %s: %v", p, info.Mode().Perm())
				}
			}
			conf, err := os.ReadFile(args[1])
			if err != nil {
				t.Fatal(err)
			}
			want := "#clear APT::Update::Pre-Invoke;\n#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n"
			if string(conf) != want {
				t.Fatalf("unsafe hooks: %s", conf)
			}
			expected := []string{"-c", args[1], "-o", "Dir::State::lists=" + filepath.Join(dir, "lists"), "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=25", "-o", "Acquire::https::Timeout=25", "-o", "APT::Update::Error-Mode=any", "update"}
			if !reflect.DeepEqual(args, expected) {
				t.Fatalf("update args: %v", args)
			}
			return nil, nil
		}
		expected := append(append([]string{}, calls[0][:len(calls[0])-1]...), "-s", "-o", "Debug::NoLocking=true", "upgrade")
		if !reflect.DeepEqual(args, expected) {
			t.Fatalf("simulation did not reuse catalog: %v", args)
		}
		return []byte("Inst openssl [1.0] (1.1 distro-security [amd64])\n"), nil
	}
	items, err := scanAptWithRunner(context.Background(), true, run, parent)
	if err != nil || len(calls) != 2 || len(items) != 1 || items[0].Classification != protocol.PatchSecurity {
		t.Fatalf("result %+v %v calls=%d", items, err, len(calls))
	}
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("catalog not removed")
	}
}

func TestIsolatedAptFailuresAreSafeAndClean(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		size int
		want string
	}{
		{"credential error", errors.New("https://alice:secret@repo.invalid private details"), 0, "refresh_failed"},
		{"timeout", context.DeadlineExceeded, 0, "timeout"},
		{"permission", os.ErrPermission, 0, "permission"},
		{"oversized", nil, patchScanOutputLimit + 1, "output_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			calls := 0
			_, err := scanAptWithRunner(context.Background(), true, func(context.Context, string, ...string) ([]byte, error) {
				calls++
				return make([]byte, tc.size), tc.err
			}, parent)
			if err == nil || err.Error() != tc.want || calls != 1 {
				t.Fatalf("err=%v calls=%d", err, calls)
			}
			entries, _ := os.ReadDir(parent)
			if len(entries) != 0 {
				t.Fatal("temporary catalog leaked")
			}
		})
	}
	t.Run("simulation failure", func(t *testing.T) {
		parent := t.TempDir()
		calls := 0
		_, err := scanAptWithRunner(context.Background(), true, func(context.Context, string, ...string) ([]byte, error) {
			calls++
			if calls == 2 {
				return nil, errors.New("secret token")
			}
			return nil, nil
		}, parent)
		entries, _ := os.ReadDir(parent)
		if err == nil || err.Error() != "scan_failed" || len(entries) != 0 {
			t.Fatalf("%v %v", err, entries)
		}
	})
	t.Run("missing temp parent", func(t *testing.T) {
		_, err := scanAptWithRunner(context.Background(), true, func(context.Context, string, ...string) ([]byte, error) { t.Fatal("runner reached"); return nil, nil }, filepath.Join(t.TempDir(), "absent"))
		if err == nil || strings.Contains(err.Error(), "absent") {
			t.Fatal(err)
		}
	})
}

func TestCachedAptDoesNotRefresh(t *testing.T) {
	calls := 0
	_, err := scanAptWithRunner(context.Background(), false, func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls++
		if !reflect.DeepEqual(args, []string{"-s", "-o", "Debug::NoLocking=true", "upgrade"}) {
			t.Fatal(args)
		}
		return nil, nil
	}, t.TempDir())
	if err != nil || calls != 1 {
		t.Fatalf("%v %d", err, calls)
	}
}

func TestPatchScanDeclinesBusyWithoutQueueing(t *testing.T) {
	a := &agent{send: make(chan []byte, 2)}
	a.patchMu.Lock()
	defer a.patchMu.Unlock()
	done := make(chan struct{})
	go func() {
		a.runPatchScan(protocol.PatchScanMsg{RequestID: "busy-request", RefreshMetadata: true})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("scan waited behind install")
	}
	var envelope protocol.Envelope
	var report protocol.PatchReportMsg
	if err := json.Unmarshal(<-a.send, &envelope); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(envelope.Data, &report); err != nil {
		t.Fatal(err)
	}
	if report.RequestID != "busy-request" || report.ErrorCode != "busy" {
		t.Fatalf("%+v", report)
	}
}

// The report answers the server's request: it echoes the request ID and claims
// a refreshed catalog only when a refresh was asked for and worked.
func TestAptHostReportClaimsOnlyARequestedRefresh(t *testing.T) {
	upgrade := []byte("Inst openssl [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.12 Ubuntu:22.04/jammy-security [amd64])\n")
	for _, tc := range []struct {
		name      string
		refresh   bool
		updateErr error
		mode      string
		err       string
		updates   int
	}{
		{"cached", false, nil, protocol.PatchScanCached, "", 0},
		{"refreshed", true, nil, protocol.PatchScanRefreshed, "", 1},
		{"refresh failed", true, errors.New("https://alice:secret@repo.invalid"), protocol.PatchScanCached, "refresh_failed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updates := 0
			rep, err := scanAptHost(context.Background(), protocol.PatchScanMsg{RequestID: "req-1", RefreshMetadata: tc.refresh}, func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[len(args)-1] == "update" {
					updates++
					return nil, tc.updateErr
				}
				return upgrade, nil
			})
			if (err == nil) != (tc.err == "") || (err != nil && err.Error() != tc.err) {
				t.Fatalf("err=%v, want %q", err, tc.err)
			}
			if rep.OS != "linux" || rep.RequestID != "req-1" || rep.ScanMode != tc.mode || updates != tc.updates {
				t.Fatalf("report %+v after %d updates", rep, updates)
			}
			if tc.err == "" && (len(rep.Patches) != 1 || rep.Patches[0].Identifier != "openssl") {
				t.Fatalf("patches %+v", rep.Patches)
			}
		})
	}
}

// Whatever the scanner says, one report leaves with the request ID and, on
// failure, only a code from the closed list: never the scanner's message.
func TestRunPatchScanQueuesOneSafeReport(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"success", nil, ""},
		{"failure with credentials", errors.New("E: https://alice:secret@repo.invalid 401"), "scan_failed"},
		{"timeout", context.DeadlineExceeded, "timeout"},
		{"permission", os.ErrPermission, "permission"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got protocol.PatchScanMsg
			a := &agent{send: make(chan []byte, 2), patchScanner: func(options protocol.PatchScanMsg) (protocol.PatchReportMsg, error) {
				got = options
				return protocol.PatchReportMsg{OS: "linux", RequestID: options.RequestID, ScanMode: protocol.PatchScanRefreshed}, tc.err
			}}
			a.runPatchScan(protocol.PatchScanMsg{RequestID: "req-2", RefreshMetadata: true})
			if got.RequestID != "req-2" || !got.RefreshMetadata {
				t.Fatalf("scanner options %+v", got)
			}
			if len(a.send) != 1 {
				t.Fatalf("queued %d frames", len(a.send))
			}
			raw := <-a.send
			var envelope protocol.Envelope
			var report protocol.PatchReportMsg
			if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Type != protocol.MsgPatchReport {
				t.Fatalf("frame %s: %v", raw, err)
			}
			if err := json.Unmarshal(envelope.Data, &report); err != nil {
				t.Fatal(err)
			}
			if report.RequestID != "req-2" || report.ErrorCode != tc.want || report.Error != tc.want {
				t.Fatalf("report %+v", report)
			}
			if strings.Contains(string(raw), "secret") {
				t.Fatalf("scanner message left the agent: %s", raw)
			}
			if !a.patchMu.TryLock() {
				t.Fatal("scan kept the patch lock")
			}
			a.patchMu.Unlock()
		})
	}
}

// Servers from before scan options send patch_scan without data, and the agent
// still scans. A malformed request is dropped without scanning.
func TestPatchScanFrameDecodesOptionsAndAcceptsOlderServers(t *testing.T) {
	calls := make(chan protocol.PatchScanMsg, 4)
	a := &agent{send: make(chan []byte, 8), patchScanner: func(options protocol.PatchScanMsg) (protocol.PatchReportMsg, error) {
		calls <- options
		return protocol.PatchReportMsg{OS: "linux", RequestID: options.RequestID}, nil
	}}
	scanned := func() protocol.PatchScanMsg {
		t.Helper()
		var options protocol.PatchScanMsg
		select {
		case options = <-calls:
		case <-time.After(2 * time.Second):
			t.Fatal("no scan ran")
		}
		select {
		case <-a.send:
		case <-time.After(2 * time.Second):
			t.Fatal("no report queued")
		}
		// The scan unlocks right after queueing; the next frame must not find it busy.
		for !a.patchMu.TryLock() {
			time.Sleep(time.Millisecond)
		}
		a.patchMu.Unlock()
		return options
	}
	bare, err := json.Marshal(protocol.Envelope{Type: protocol.MsgPatchScan})
	if err != nil {
		t.Fatal(err)
	}
	a.handleFrame(bare)
	if options := scanned(); options != (protocol.PatchScanMsg{}) {
		t.Fatalf("bare request options %+v", options)
	}
	a.handleFrame(frameOf(t, protocol.MsgPatchScan, protocol.PatchScanMsg{RequestID: "req-3", RefreshMetadata: true}))
	if options := scanned(); options.RequestID != "req-3" || !options.RefreshMetadata {
		t.Fatalf("request options %+v", options)
	}
	a.handleFrame(frameOf(t, protocol.MsgPatchScan, "not an object"))
	select {
	case options := <-calls:
		t.Fatalf("malformed request scanned: %+v", options)
	case <-time.After(200 * time.Millisecond):
	}
}
