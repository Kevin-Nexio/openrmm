package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

// Runs in the PostgreSQL CI job. A Mac reports the hostname its network hands
// out and the Computer Name set on it; devices.macos_name chooses which one is
// the device's name. Switching the option renames every Mac at once and no
// other device, and a search finds a Mac by either name.
func TestMacOSDeviceNameIntegration(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	st := newIsolatedStore(t, "macos_name", url)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	suffix := uuid.NewString()[:8]
	network, computer := "imac-"+suffix+".localdomain", "Front Desk iMac "+suffix
	agent := func(host, osName string) string {
		t.Helper()
		a, err := st.CreateAgent(ctx, host, osName, "arm64", "0.14.0", "hash-"+uuid.NewString(), nil, nil)
		must(err)
		return a.ID
	}
	mac, win := agent(network, "darwin"), agent("WIN-"+suffix, "windows")
	// A Mac whose agent predates the option: migration 046 kept its hostname as
	// the reported one, and it reported no Computer Name.
	oldMac := agent("old-mac-"+suffix, "darwin")
	_, err := st.pool.Exec(ctx, `UPDATE agents SET reported_hostname = hostname WHERE id = $1`, oldMac)
	must(err)

	register := func(id string, names AgentNames, osName string) {
		t.Helper()
		must(st.RefreshAgentInfo(ctx, id, names, osName, "arm64", "0.14.0"))
	}
	name := func(id string) *models.Agent {
		t.Helper()
		a, err := st.GetAgent(ctx, id)
		must(err)
		return a
	}

	// Registered under the default: shown by the hostname its OS reports.
	source := models.MacOSNameHostname
	register(mac, AgentNames{Shown: models.ShownHostname(source, "darwin", network, computer), Reported: network, ComputerName: computer}, "darwin")
	register(win, AgentNames{Shown: "WIN-" + suffix, Reported: "WIN-" + suffix}, "windows")
	if a := name(mac); a.Hostname != network || a.ReportedHostname != network || a.ComputerName != computer {
		t.Fatalf("Mac after registering = (%q, %q, %q), want shown and reported %q, computer %q", a.Hostname, a.ReportedHostname, a.ComputerName, network, computer)
	}

	// The option renames the Mac that reported a Computer Name, and nothing else.
	n, err := st.ApplyMacOSNameSource(ctx, models.MacOSNameComputerName)
	must(err)
	if n != 1 {
		t.Fatalf("switching to the Computer Name renamed %d devices, want 1", n)
	}
	if a := name(mac); a.Hostname != computer || a.ReportedHostname != network {
		t.Fatalf("Mac after switching = (%q, %q), want shown %q and reported %q kept", a.Hostname, a.ReportedHostname, computer, network)
	}
	if a := name(win); a.Hostname != "WIN-"+suffix {
		t.Fatalf("Windows device renamed to %q", a.Hostname)
	}
	if a := name(oldMac); a.Hostname != "old-mac-"+suffix {
		t.Fatalf("a Mac without a Computer Name was renamed to %q", a.Hostname)
	}
	// A Windows device that now claims to be a Mac gets neither a Computer
	// Name nor a name taken from one: the enrolled OS decides. Its OS is kept
	// too (ErrAgentOSChanged), as for any device naming another OS.
	spoof := AgentNames{Shown: "Spoofed Mac " + suffix, Reported: "WIN-" + suffix, ComputerName: "Spoofed Mac " + suffix}
	if err := st.RefreshAgentInfo(ctx, win, spoof, "darwin", "amd64", "0.14.0"); !errors.Is(err, ErrAgentOSChanged) {
		t.Fatalf("Windows device registering as darwin: err = %v, want ErrAgentOSChanged", err)
	}
	if a := name(win); a.Hostname != "WIN-"+suffix || a.ComputerName != "" || a.OS != "windows" {
		t.Fatalf("Windows device claiming to be a Mac = (%q, computer %q, os %q), want its own hostname, no Computer Name, windows", a.Hostname, a.ComputerName, a.OS)
	}

	// Switching again changes nothing more.
	if n, err := st.ApplyMacOSNameSource(ctx, models.MacOSNameComputerName); err != nil || n != 0 {
		t.Fatalf("switching to the same option again = (%d, %v), want (0, nil)", n, err)
	}

	// A search finds the Mac by either name, whichever is shown.
	for _, q := range []string{"Front Desk iMac " + suffix, "imac-" + suffix} {
		found, err := st.SearchAgents(ctx, q, 10)
		must(err)
		if len(found) != 1 || found[0].ID != mac {
			t.Fatalf("SearchAgents(%q) = %d device(s), want the Mac", q, len(found))
		}
	}

	// And back: the reported hostname again.
	n, err = st.ApplyMacOSNameSource(ctx, models.MacOSNameHostname)
	must(err)
	if n != 1 || name(mac).Hostname != network {
		t.Fatalf("switching back renamed %d device(s), Mac shown as %q; want 1 and %q", n, name(mac).Hostname, network)
	}
}
