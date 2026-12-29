package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/p1ngu/rmm/internal/protocol"
)

type dockerCommand func(context.Context, ...string) ([]byte, error)

// The template is a closed projection. In particular, .Config and .State.Health
// must not be serialized wholesale: they contain secrets and health-check logs.
// The CLI runs it on the raw JSON, where a container can have no labels at all
// (null), and a label as long as its image wants. Neither may cost the others.
const dockerInspectProjection = `{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}"none"{{end}},"restart_count":{{.RestartCount}},"started_at":{{json .State.StartedAt}},"compose_project":{{with .Config.Labels}}{{with index . "com.docker.compose.project"}}{{if le (len .) 255}}{{json .}}{{else}}""{{end}}{{else}}""{{end}}{{else}}""{{end}},"compose_service":{{with .Config.Labels}}{{with index . "com.docker.compose.service"}}{{if le (len .) 255}}{{json .}}{{else}}""{{end}}{{else}}""{{end}}{{else}}""{{end}}}`

func dockerFailure(code string) protocol.DockerSnapshot {
	return protocol.DockerSnapshot{Status: protocol.DockerUnavailable, ErrorCode: code, Containers: []protocol.DockerContainer{}}
}

func collectDocker(ctx context.Context) protocol.DockerSnapshot {
	return observeLocalDocker(ctx, collectDockerWith)
}

func observeLocalDocker(ctx context.Context, observe func(context.Context, dockerCommand) protocol.DockerSnapshot) protocol.DockerSnapshot {
	if os.Getenv("RMM_DOCKER_MONITORING") == "false" {
		return protocol.DockerSnapshot{Status: protocol.DockerUnsupported, ErrorCode: "disabled"}
	}
	if runtime.GOOS != "linux" {
		return protocol.DockerSnapshot{Status: protocol.DockerUnsupported, ErrorCode: "platform_unsupported"}
	}
	program := ""
	for _, p := range []string{"/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker"} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			program = p
			break
		}
	}
	if program == "" {
		return protocol.DockerSnapshot{Status: protocol.DockerNotInstalled, ErrorCode: "cli_missing"}
	}
	// Do not inherit the operator's remote context, TLS configuration or auth
	// store. The agent observes only the rootful engine of this Linux endpoint.
	cfg, err := os.MkdirTemp("", "openrmm-docker-")
	if err != nil {
		return dockerFailure("collection_failed")
	}
	defer os.RemoveAll(cfg)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return observe(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
		args = append([]string{"--config", cfg, "--host", "unix:///var/run/docker.sock"}, args...)
		return dockerCommandOutput(ctx, program, args...)
	})
}

func collectDockerWith(ctx context.Context, run dockerCommand) protocol.DockerSnapshot {
	containers, code := dockerContainers(ctx, run)
	if code != "" {
		if ctx.Err() != nil {
			code = "collection_timeout"
		}
		return dockerFailure(code)
	}
	result := protocol.DockerSnapshot{Status: protocol.DockerAvailable, Containers: containers}
	if err := result.Validate(); err != nil {
		return dockerFailure("collection_failed")
	}
	// A failed sample leaves its containers "not sampled"; it does not discard
	// the inventory just read.
	samples := sampleDocker(ctx, run, containers)
	for i := range containers {
		c := &containers[i]
		if s, ok := samples[c.ID]; ok && c.State == "running" {
			c.CPUPercent = &s.cpu
			c.MemoryUsedBytes = &s.used
			if s.limit > 0 {
				c.MemoryLimitBytes = &s.limit
			}
		}
	}
	return result
}

// dockerContainers reads every container, or reports why it could not.
//
// A container can be removed between the listing and the reading, as
// "docker run --rm" does all day on a build host, and "docker inspect" then
// fails although it printed the others. The reading is repeated with a new
// listing; if containers vanish again, the others are kept once a listing
// confirms that those are gone. A container that exists but cannot be read
// still fails the collection.
func dockerContainers(ctx context.Context, run dockerCommand) ([]protocol.DockerContainer, string) {
	for attempt := 1; ; attempt++ {
		ids, code := listDocker(ctx, run)
		if code != "" || len(ids) == 0 {
			return []protocol.DockerContainer{}, code
		}
		args := append([]string{"inspect", "--type", "container", "--format", dockerInspectProjection}, ids...)
		out, err := run(ctx, args...)
		containers, missing, parseErr := parseDockerContainers(out, ids)
		if parseErr != nil || ctx.Err() != nil || (err != nil && len(missing) == 0) {
			return nil, "collection_failed"
		}
		if len(missing) == 0 {
			return containers, ""
		}
		if attempt == 1 {
			continue
		}
		left, code := listDocker(ctx, run)
		if code != "" {
			return nil, code
		}
		for _, id := range left {
			if missing[id] {
				return nil, "collection_failed"
			}
		}
		return containers, ""
	}
}

func listDocker(ctx context.Context, run dockerCommand) ([]string, string) {
	out, err := run(ctx, "container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}")
	if err != nil {
		return nil, "engine_unavailable"
	}
	ids := strings.Fields(string(out))
	if len(ids) > protocol.MaxDockerContainers {
		return nil, "limit_exceeded"
	}
	for _, id := range ids {
		if !protocol.ValidDockerID(id) {
			return nil, "collection_failed"
		}
	}
	return ids, ""
}

// parseDockerContainers returns the containers of an inspect output and which
// of the requested ids it does not have.
func parseDockerContainers(out []byte, ids []string) ([]protocol.DockerContainer, map[string]bool, error) {
	missing := map[string]bool{}
	for _, id := range ids {
		missing[id] = true
	}
	containers := []protocol.DockerContainer{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var c protocol.DockerContainer
		err := dec.Decode(&c)
		if err == io.EOF {
			return containers, missing, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if !missing[c.ID] {
			return nil, nil, errors.New("unexpected container")
		}
		delete(missing, c.ID)
		c.Name = strings.TrimPrefix(c.Name, "/")
		// Labels are free text that an image can bring along. One that Compose
		// did not write is left out; it must not cost the whole inventory.
		if !protocol.ValidDockerCompose(c.ComposeProject) {
			c.ComposeProject = ""
		}
		if !protocol.ValidDockerCompose(c.ComposeService) {
			c.ComposeService = ""
		}
		if c.StartedAt != nil && c.StartedAt.IsZero() {
			c.StartedAt = nil
		}
		containers = append(containers, c)
	}
}

// sampleDocker reads CPU and memory of the running containers. Stopped ones are
// not asked for: Docker answers with zeroes, which would look like a
// measurement. The command fails as a whole when one of its containers is gone,
// so it is tried once more with those that remain.
func sampleDocker(ctx context.Context, run dockerCommand, containers []protocol.DockerContainer) map[string]dockerStats {
	var ids []string
	for _, c := range containers {
		if c.State == "running" {
			ids = append(ids, c.ID)
		}
	}
	for attempt := 1; len(ids) > 0; attempt++ {
		out, err := run(ctx, append([]string{"stats", "--no-stream", "--no-trunc", "--format", "{{json .}}"}, ids...)...)
		if err == nil {
			samples, err := parseDockerStats(out)
			if err != nil {
				return nil
			}
			return samples
		}
		left, code := listDocker(ctx, run)
		if attempt == 2 || code != "" {
			return nil
		}
		exists := map[string]bool{}
		for _, id := range left {
			exists[id] = true
		}
		ids = slices.DeleteFunc(ids, func(id string) bool { return !exists[id] })
	}
	return nil
}

type dockerStats struct {
	cpu         float64
	used, limit int64
}

func parseDockerStats(out []byte) (map[string]dockerStats, error) {
	result := map[string]dockerStats{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var row struct{ ID, CPUPerc, MemUsage string }
		err := dec.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if row.CPUPerc == "--" {
			continue // the container stopped while it was being sampled
		}
		if !protocol.ValidDockerID(row.ID) {
			return nil, errors.New("invalid stats identity")
		}
		if _, exists := result[row.ID]; exists {
			return nil, errors.New("duplicate stats identity")
		}
		cpu, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(row.CPUPerc), "%"), 64)
		if err != nil || math.IsNaN(cpu) || math.IsInf(cpu, 0) || cpu < 0 || cpu > 1e8 {
			return nil, errors.New("invalid CPU statistics")
		}
		used, limit, ok := strings.Cut(row.MemUsage, "/")
		if !ok {
			return nil, errors.New("invalid memory statistics")
		}
		u, err := dockerBytes(used)
		if err != nil {
			return nil, err
		}
		l, err := dockerBytes(limit)
		if err != nil {
			return nil, err
		}
		result[row.ID] = dockerStats{cpu: cpu, used: u, limit: l}
		if len(result) > protocol.MaxDockerContainers {
			return nil, errors.New("too many statistics")
		}
	}
	return result, nil
}

func dockerBytes(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	units := []struct {
		suffix string
		factor float64
	}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}, {"TB", 1e12}, {"GB", 1e9}, {"MB", 1e6}, {"kB", 1e3}, {"KB", 1e3}, {"B", 1}}
	for _, u := range units {
		if strings.HasSuffix(raw, u.suffix) {
			n, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(raw, u.suffix)), 64)
			n *= u.factor
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1<<53-1 {
				return 0, errors.New("invalid memory quantity")
			}
			return int64(math.Round(n)), nil
		}
	}
	return 0, errors.New("unknown memory unit")
}

type dockerCapture struct {
	buf      bytes.Buffer
	cancel   context.CancelFunc
	exceeded bool
}

func (b *dockerCapture) Write(p []byte) (int, error) {
	n := len(p)
	left := protocol.MaxDockerSnapshotBytes - b.buf.Len()
	if len(p) > left {
		b.buf.Write(p[:left])
		b.exceeded = true
		b.cancel()
	} else {
		b.buf.Write(p)
	}
	return n, nil
}

func dockerCommandOutput(ctx context.Context, program string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	capture := &dockerCapture{cancel: cancel}
	cmd.Stdout = capture
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if capture.exceeded {
		return nil, errors.New("Docker output budget exceeded")
	}
	return capture.buf.Bytes(), err
}

// setDockerMonitoring starts or stops the collection as the server asks. Every
// connection begins with it stopped, so a server that never asks (or an older
// one) gets no Docker data.
func (a *agent) setDockerMonitoring(enabled bool) {
	a.dockerMu.Lock()
	defer a.dockerMu.Unlock()
	if enabled == (a.dockerStop != nil) || (enabled && runtime.GOOS != "linux") {
		return
	}
	if !enabled {
		a.dockerStop()
		a.dockerStop = nil
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.dockerStop = cancel
	go a.dockerLoop(ctx, a.send, time.Minute, collectDocker)
}

func (a *agent) dockerMonitoring() bool {
	a.dockerMu.Lock()
	defer a.dockerMu.Unlock()
	return a.dockerStop != nil
}

// A connection owns its output channel. An old collection finishing during a
// reconnect can never enqueue a stale snapshot on the new transport.
func (a *agent) dockerLoop(ctx context.Context, out chan<- []byte, every time.Duration, collect func(context.Context) protocol.DockerSnapshot) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var reported protocol.DockerSnapshot
	for {
		a.dockerCollectMu.Lock()
		if ctx.Err() != nil {
			a.dockerCollectMu.Unlock()
			return
		}
		snapshot := collect(ctx)
		a.dockerCollectMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		// "There is no Docker here" is said once, not every minute.
		absent := snapshot.Status == protocol.DockerNotInstalled || snapshot.Status == protocol.DockerUnsupported
		if !absent || snapshot.Status != reported.Status || snapshot.ErrorCode != reported.ErrorCode {
			data, _ := json.Marshal(snapshot)
			frame, _ := json.Marshal(protocol.Envelope{Type: protocol.MsgDockerSnapshot, Data: data})
			select {
			case out <- frame:
				reported = snapshot
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func dockerCheck(snapshot protocol.DockerSnapshot, checked, timeNow time.Time, raw json.RawMessage) (success, unknown bool, output string) {
	cfg, err := protocol.NormalizeDockerCheck(raw)
	if err != nil {
		return false, true, "Invalid Docker check configuration."
	}
	if snapshot.Status != protocol.DockerAvailable || checked.IsZero() || timeNow.Sub(checked) > protocol.DockerFreshFor || timeNow.Before(checked) {
		return false, true, "Docker collection is unavailable or stale."
	}
	for _, c := range snapshot.Containers {
		if c.Name == cfg.Container {
			if c.State != "running" {
				return false, false, fmt.Sprintf("Container %s is %s.", cfg.Container, c.State)
			}
			if cfg.Mode == "healthy" && c.Health != "healthy" {
				return false, false, fmt.Sprintf("Container %s health is %s.", cfg.Container, c.Health)
			}
			return true, false, fmt.Sprintf("Container %s satisfies %s.", cfg.Container, cfg.Mode)
		}
	}
	return false, false, fmt.Sprintf("Container %s is missing.", cfg.Container)
}

// Every scheduled check reads the requested container again. Reusing the minute
// snapshot would count one sample as several consecutive failures/recoveries.
func dockerCheckSnapshot(ctx context.Context, cfg protocol.DockerCheckConfig, run dockerCommand) protocol.DockerSnapshot {
	return collectDockerWith(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "stats" {
			return nil, nil
		} // checks need fresh state, not resource sampling
		if args[0] == "container" {
			args = append(args, "--filter", "name=^/"+regexp.QuoteMeta(cfg.Container)+"$")
		}
		return run(ctx, args...)
	})
}

func dockerCheckWith(ctx context.Context, raw json.RawMessage, run dockerCommand) (bool, bool, string) {
	cfg, err := protocol.NormalizeDockerCheck(raw)
	if err != nil {
		return false, true, "Invalid Docker check configuration."
	}
	snapshot := dockerCheckSnapshot(ctx, cfg, run)
	now := time.Now()
	return dockerCheck(snapshot, now, now, raw)
}

func (a *agent) runDockerCheck(ctx context.Context, raw json.RawMessage) (bool, bool, string) {
	if !a.dockerMonitoring() {
		return false, true, "Docker monitoring is off."
	}
	cfg, err := protocol.NormalizeDockerCheck(raw)
	if err != nil {
		return false, true, "Invalid Docker check configuration."
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	snapshot := observeLocalDocker(ctx, func(ctx context.Context, run dockerCommand) protocol.DockerSnapshot {
		return dockerCheckSnapshot(ctx, cfg, run)
	})
	now := time.Now()
	return dockerCheck(snapshot, now, now, raw)
}
