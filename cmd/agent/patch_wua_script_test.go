package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/protocol"
)

// fakeWUA replaces the Windows Update Agent's COM objects for the script that
// follows it, so the install script runs for real without searching for or
// installing anything. Every update handed to the installer succeeds, except
// KB5050006, which fails with 0x80240022, and KB5050007, which does not
// download. A test can set $needTerms, so an update whose licence terms were
// not accepted does not start; $termsError, so accepting the terms of a feature
// update throws; and $searchError, so the search throws.
const fakeWUA = `
function FakeUpdate($kb, $uid, $category) {
  $kbs = [System.Collections.ArrayList]@(); if ($kb) { [void]$kbs.Add($kb) }
  $u = [pscustomobject]@{ KBArticleIDs=$kbs; Identity=[pscustomobject]@{ UpdateID=$uid }; EulaAccepted=$false; IsDownloaded=$false
    Categories=@([pscustomobject]@{ CategoryID='72e7624a-5b00-45d2-b92f-e561c0a6a160' }, [pscustomobject]@{ CategoryID=$category }) }
  $u | Add-Member -PassThru ScriptMethod AcceptEula {
    if ($termsError -and $this.Categories[1].CategoryID -eq '3689bdc8-b205-4af4-8d4a-a63924c5e9d5') { throw [System.Runtime.InteropServices.COMException]::new('no terms', -2145124318) }
    $this.EulaAccepted = $true
  }
}
$offered = @(
  (FakeUpdate '5050001' '00000000-0000-0000-0000-000000000001' 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83'),
  (FakeUpdate '5050002' '00000000-0000-0000-0000-000000000002' '3689BDC8-B205-4AF4-8D4A-A63924C5E9D5'),
  (FakeUpdate '' '00000000-0000-0000-0000-000000000003' '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'),
  (FakeUpdate '5050004' '00000000-0000-0000-0000-000000000004' '3689bdc8-b205-4af4-8d4a-a63924c5e9d5'),
  (FakeUpdate '5050004' '00000000-0000-0000-0000-000000000005' '0fa1201d-4330-4fa8-8ae9-b877473b6441'),
  (FakeUpdate '5050006' '00000000-0000-0000-0000-000000000006' 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83'),
  (FakeUpdate '5050007' '00000000-0000-0000-0000-000000000007' 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83')
)
function FakeResult($code, $hresult) { [pscustomobject]@{ ResultCode=$code; HResult=$hresult } }
function New-Object {
  param([string]$ComObject)
  if ($ComObject -eq 'Microsoft.Update.UpdateColl') { return ,([System.Collections.ArrayList]@()) }
  $searcher = [pscustomobject]@{} | Add-Member -PassThru ScriptMethod Search {
    if ($searchError) { throw [System.Runtime.InteropServices.COMException]::new('Exception from HRESULT: 0x8024402C', -2145107924) }
    [pscustomobject]@{ Updates=$offered }
  }
  $downloader = [pscustomobject]@{ Updates=$null } | Add-Member -PassThru ScriptMethod Download {
    foreach ($u in $this.Updates) { $u.IsDownloaded = -not ($u.KBArticleIDs -contains '5050007') }
    [pscustomobject]@{ Updates=$this.Updates } | Add-Member -PassThru ScriptMethod GetUpdateResult {
      param($i)
      if ($this.Updates[$i].IsDownloaded) { FakeResult 2 0 } else { FakeResult 4 (-2145124329) }
    }
  }
  $installer = [pscustomobject]@{ Updates=$null } | Add-Member -PassThru ScriptMethod Install {
    if ($this.Updates.Count -eq 0) { throw 'nothing to install' }
    [pscustomobject]@{ RebootRequired=$true; Updates=$this.Updates } | Add-Member -PassThru ScriptMethod GetUpdateResult {
      param($i)
      $u = $this.Updates[$i]
      if ($needTerms -and -not $u.EulaAccepted) { return FakeResult 0 0 }
      if (-not $u.IsDownloaded) { throw 'not downloaded' }
      if ($u.KBArticleIDs -contains '5050006') { return FakeResult 4 (-2145124318) }
      FakeResult 2 0
    }
  }
  $session = [pscustomobject]@{ s=$searcher; d=$downloader; i=$installer }
  $session | Add-Member ScriptMethod CreateUpdateSearcher { $this.s }
  $session | Add-Member ScriptMethod CreateUpdateDownloader { $this.d }
  $session | Add-Member ScriptMethod CreateUpdateInstaller { $this.i }
  $session
}
`

// runFakeInstall runs the install script for a request against fakeWUA, after
// the settings a test gives it.
func runFakeInstall(t *testing.T, settings string, ids []string, featureUpdates bool) ([]protocol.PatchResultItem, bool) {
	t.Helper()
	if _, err := exec.LookPath("powershell"); err != nil {
		t.Skip("needs powershell")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := agentPowerShell(ctx, fakeWUA+settings+"\n"+windowsInstallScript(ids, featureUpdates))
	if err != nil {
		t.Fatal(err)
	}
	return parseWUAInstall(out, ids)
}

// The install script refuses a feature update in a request that is not marked
// for them, whatever the server took it for, and installs it in one that is.
func TestInstallScriptRefusesUnmarkedFeatureUpdates(t *testing.T) {
	cases := []struct {
		name           string
		ids            []string
		featureUpdates bool
		want           map[string]bool // identifier: installed
	}{
		{"unmarked", []string{"KB5050001", "KB5050002", "00000000-0000-0000-0000-000000000003"}, false,
			map[string]bool{"KB5050001": true, "KB5050002": false, "00000000-0000-0000-0000-000000000003": false}},
		{"marked", []string{"KB5050002", "00000000-0000-0000-0000-000000000003"}, true,
			map[string]bool{"KB5050002": true, "00000000-0000-0000-0000-000000000003": true}},
		{"a KB shared with another update installs only that one", []string{"KB5050004"}, false,
			map[string]bool{"KB5050004": true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			results, _ := runFakeInstall(t, "", c.ids, c.featureUpdates)
			if len(results) != len(c.want) {
				t.Fatalf("results = %+v", results)
			}
			for _, r := range results {
				installed, asked := c.want[r.Identifier]
				if !asked || r.Success != installed {
					t.Errorf("%s: %+v", r.Identifier, r)
				}
				if !installed && r.Error != wuaUpgradeRefused {
					t.Errorf("%s: error = %q", r.Identifier, r.Error)
				}
			}
		})
	}
}

func TestWindowsInstallScript(t *testing.T) {
	plain := windowsInstallScript([]string{"KB1", "KB2"}, false)
	if !strings.Contains(plain, "'KB1,KB2'") || !strings.Contains(plain, "$featureUpdates = $false") {
		t.Fatal("an unmarked request must list its identifiers and refuse feature updates")
	}
	if marked := windowsInstallScript([]string{"KB1"}, true); !strings.Contains(marked, "$featureUpdates = $true") {
		t.Fatal("a marked request must allow feature updates")
	}
	if strings.Contains(plain, "__") {
		t.Fatal("a placeholder was left in the script")
	}
}

func TestParseWUAInstallKeepsTheReason(t *testing.T) {
	results, reboot := parseWUAInstall(`[{"identifier":"KB1","success":false,"reboot":false,"error":"refused"},{"identifier":"KB2","success":false,"reboot":false},{"identifier":"KB3","success":true,"reboot":true}]`, nil)
	want := []protocol.PatchResultItem{{Identifier: "KB1", Error: "refused"}, {Identifier: "KB2", Error: "install failed"}, {Identifier: "KB3", Success: true, RebootRequired: true}}
	if !reboot || len(results) != len(want) {
		t.Fatalf("results = %+v, reboot %v", results, reboot)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Errorf("result %d = %+v, want %+v", i, results[i], want[i])
		}
	}
}
