package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/protocol"
)

// dockerFake is an engine whose containers can vanish between two commands.
type dockerFake struct {
	running []string                // every container, by id
	before  map[string]func(n int)  // runs before the nth use of a command
	fails   map[string]func() error // a command that fails whatever it is asked
	uses    map[string]int
}

func dockerFakeID(c string) string { return strings.Repeat(c, 64) }

func (f *dockerFake) run(_ context.Context, args ...string) ([]byte, error) {
	name := args[0]
	if f.uses == nil {
		f.uses = map[string]int{}
	}
	f.uses[name]++
	if hook := f.before[name]; hook != nil {
		hook(f.uses[name])
	}
	if fail := f.fails[name]; fail != nil {
		return nil, fail()
	}
	if name == "container" {
		return []byte(strings.Join(f.running, "\n")), nil
	}
	// As the CLI: what exists is printed, and a missing one fails the command.
	// "stats" prints nothing at all then.
	var out strings.Builder
	var err error
	for _, id := range args {
		if !protocol.ValidDockerID(id) {
			continue
		}
		switch {
		case !slices.Contains(f.running, id):
			err = errors.New("exit status 1")
		case name == "inspect":
			out.WriteString(`{"id":"` + id + `","name":"/c-` + id[:1] + `","image":"job","state":"running","health":"none","restart_count":0}` + "\n")
		default:
			out.WriteString(`{"ID":"` + id + `","CPUPerc":"1.5%","MemUsage":"1MiB / 2MiB"}` + "\n")
		}
	}
	if name == "stats" && err != nil {
		return nil, err
	}
	return []byte(out.String()), err
}

func (f *dockerFake) remove(c string) {
	f.running = slices.DeleteFunc(f.running, func(id string) bool { return id == dockerFakeID(c) })
}

func dockerSeen(s protocol.DockerSnapshot) (names string) {
	for _, c := range s.Containers {
		names += c.Name[2:]
		if c.CPUPercent != nil {
			names += "+"
		}
	}
	return names
}

// A container removed while the collection runs ("docker run --rm") costs that
// container, not the whole report. "+" marks a container with a sample.
func TestDockerCollectionSurvivesVanishedContainers(t *testing.T) {
	a, b, c := dockerFakeID("a"), dockerFakeID("b"), dockerFakeID("c")
	for _, tc := range []struct {
		name string
		make func() *dockerFake
		want string
		code string
	}{
		{"removed before the reading", func() *dockerFake {
			f := &dockerFake{running: []string{a, b}}
			f.before = map[string]func(int){"inspect": func(n int) {
				if n == 1 {
					f.remove("b")
				}
			}}
			return f
		}, "a+", ""},
		{"recreated under a new id", func() *dockerFake {
			f := &dockerFake{running: []string{a, b}}
			f.before = map[string]func(int){"inspect": func(n int) {
				if n == 1 {
					f.running = []string{a, c}
				}
			}}
			return f
		}, "a+c+", ""},
		{"one removed at each reading", func() *dockerFake {
			f := &dockerFake{running: []string{a, b, c}}
			f.before = map[string]func(int){"inspect": func(n int) { f.remove([]string{"", "b", "c"}[n]) }}
			return f
		}, "a+", ""},
		{"removed before the samples", func() *dockerFake {
			f := &dockerFake{running: []string{a, b}}
			f.before = map[string]func(int){"stats": func(n int) {
				if n == 1 {
					f.remove("b")
				}
			}}
			return f
		}, "a+b", ""},
		{"no samples at all", func() *dockerFake {
			return &dockerFake{running: []string{a, b}, fails: map[string]func() error{"stats": func() error { return errors.New("exit status 1") }}}
		}, "ab", ""},
		{"exists but cannot be read", func() *dockerFake {
			return &dockerFake{running: []string{a}, fails: map[string]func() error{"inspect": func() error { return errors.New("exit status 1") }}}
		}, "", "collection_failed"},
		{"engine stops halfway", func() *dockerFake {
			f := &dockerFake{running: []string{a, b}}
			f.before = map[string]func(int){"inspect": func(int) {
				f.fails = map[string]func() error{"inspect": func() error { return errors.New("exit status 1") }, "container": func() error { return errors.New("exit status 1") }}
			}}
			return f
		}, "", "engine_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.make()
			got := collectDockerWith(context.Background(), f.run)
			if dockerSeen(got) != tc.want || got.ErrorCode != tc.code || (got.Status == protocol.DockerAvailable) != (tc.code == "") {
				t.Fatalf("got %q %s/%s after %v, want %q %s", dockerSeen(got), got.Status, got.ErrorCode, f.uses, tc.want, tc.code)
			}
		})
	}
}

// A check of a container being recreated reads the new one, not "missing".
func TestDockerCheckFollowsARecreatedContainer(t *testing.T) {
	old, now := dockerFakeID("a"), dockerFakeID("a")[:63]+"b"
	f := &dockerFake{running: []string{old}}
	f.before = map[string]func(int){"inspect": func(n int) {
		if n == 1 {
			f.running = []string{now}
		}
	}}
	if ok, unknown, out := dockerCheckWith(context.Background(), json.RawMessage(`{"container":"c-a"}`), f.run); !ok || unknown {
		t.Fatalf("ok=%v unknown=%v %s", ok, unknown, out)
	}
}

// "docker stats" prints dashes for a container that stops while it is sampled.
func TestDockerStatsSkipsAStoppedContainer(t *testing.T) {
	a, b := dockerFakeID("a"), dockerFakeID("b")
	stats, err := parseDockerStats([]byte(`{"ID":"` + a + `","CPUPerc":"--","MemUsage":"-- / --"}` + "\n" + `{"ID":"` + b + `","CPUPerc":"2%","MemUsage":"1B / 2B"}`))
	if err != nil || len(stats) != 1 || stats[b].cpu != 2 {
		t.Fatalf("%+v %v", stats, err)
	}
}

func dockerSnapshotIn(t *testing.T, frame []byte) protocol.DockerSnapshot {
	t.Helper()
	var env protocol.Envelope
	var s protocol.DockerSnapshot
	if json.Unmarshal(frame, &env) != nil || env.Type != protocol.MsgDockerSnapshot || json.Unmarshal(env.Data, &s) != nil {
		t.Fatalf("not a Docker snapshot: %s", frame)
	}
	return s
}

// A host without Docker says so once per connection; one with Docker reports
// every time.
func TestDockerLoopReportsAbsenceOnce(t *testing.T) {
	absent := protocol.DockerSnapshot{Status: protocol.DockerNotInstalled, ErrorCode: "cli_missing"}
	available := protocol.DockerSnapshot{Status: protocol.DockerAvailable}
	down := protocol.DockerSnapshot{Status: protocol.DockerUnavailable, ErrorCode: "engine_unavailable"}
	seq := []protocol.DockerSnapshot{absent, absent, absent, available, available, down, down, absent, absent}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan []byte, len(seq))
	i := 0
	(&agent{}).dockerLoop(ctx, out, time.Millisecond, func(context.Context) protocol.DockerSnapshot {
		s := seq[i]
		if i++; i == len(seq) {
			defer time.AfterFunc(50*time.Millisecond, cancel)
			i--
		}
		return s
	})
	var got []string
	for len(out) > 0 {
		got = append(got, dockerSnapshotIn(t, <-out).Status)
	}
	want := []string{absent.Status, available.Status, available.Status, down.Status, down.Status, absent.Status}
	if !slices.Equal(got, want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
}

// Nothing is collected before the server asks, and nothing after it stops
// asking. RMM_DOCKER_MONITORING=false keeps this test, like a device whose
// owner opted out, away from the real engine.
func TestDockerMonitoringFollowsTheServer(t *testing.T) {
	t.Setenv("RMM_DOCKER_MONITORING", "false")
	a := newDedupeAgent(t, filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { a.setDockerMonitoring(false) })
	check := func() string {
		_, unknown, out := a.runDockerCheck(context.Background(), json.RawMessage(`{"container":"web"}`))
		if !unknown {
			t.Fatalf("a check without monitoring is not unknown: %s", out)
		}
		return out
	}
	if out := check(); out != "Docker monitoring is off." {
		t.Fatalf("check before the server asks: %s", out)
	}
	nothingQueued(t, a)

	set := func(on bool) {
		a.handleFrame(frameOf(t, protocol.MsgDockerConfig, protocol.DockerConfigMsg{Enabled: on}))
	}
	set(true)
	if runtime.GOOS != "linux" {
		nothingQueued(t, a)
		return
	}
	select {
	case frame := <-a.send:
		if s := dockerSnapshotIn(t, frame); s.ErrorCode != "disabled" {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report after the server asked")
	}
	set(true) // told twice, still one collection
	nothingQueued(t, a)
	if out := check(); out == "Docker monitoring is off." {
		t.Fatal("the check does not know the server asked")
	}
	stop, stopped := a.dockerStop, false
	a.dockerStop = func() { stopped = true; stop() }
	set(false)
	set(false)
	if !stopped || a.dockerMonitoring() || check() != "Docker monitoring is off." {
		t.Fatal("collection goes on after the server turned it off")
	}
	nothingQueued(t, a)
}

// An image can bring any text in the Compose labels. It is left out, and the
// container and its neighbours stay in the inventory.
func TestDockerIgnoresLabelsComposeDidNotWrite(t *testing.T) {
	odd, plain := dockerFakeID("a"), dockerFakeID("b")
	for _, label := range []string{"a\nb", "a\u202eb", "a b", strings.Repeat("x", 256)} {
		quoted, _ := json.Marshal(label)
		row := func(id, project, service string) string {
			return `{"id":"` + id + `","name":"/c-` + id[:1] + `","image":"job","state":"exited","health":"none","restart_count":0,"compose_project":` + project + `,"compose_service":` + service + "}\n"
		}
		got := collectDockerWith(context.Background(), func(_ context.Context, args ...string) ([]byte, error) {
			if args[0] == "container" {
				return []byte(odd + "\n" + plain), nil
			}
			return []byte(row(odd, string(quoted), string(quoted)) + row(plain, `"shop"`, `"web"`)), nil
		})
		if got.Status != protocol.DockerAvailable || len(got.Containers) != 2 {
			t.Fatalf("%q cost the inventory: %+v", label, got)
		}
		if c := got.Containers[0]; c.ComposeProject != "" || c.ComposeService != "" {
			t.Fatalf("%q was reported: %+v", label, c)
		}
		if c := got.Containers[1]; c.ComposeProject != "shop" || c.ComposeService != "web" {
			t.Fatalf("a real label was lost: %+v", c)
		}
	}
}
