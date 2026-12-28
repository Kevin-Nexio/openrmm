package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/p1ngu/rmm/internal/protocol"
)

// ---------- scan ----------

// scanPatches returns the OS patches currently missing on this host. Each OS
// scanner shells out to the native tool (WUA / apt / dnf / softwareupdate) — all
// CGO-free. NOTE: validate the exact parsing on real endpoints per OS.
func scanPatches(options protocol.PatchScanMsg) (protocol.PatchReportMsg, error) {
	rep := newPatchReport(runtime.GOOS, options.RequestID)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	switch runtime.GOOS {
	case "windows":
		var err error
		rep.Patches, err = scanWindowsPatches(ctx)
		return rep, err
	case "linux":
		if hasCmd("apt-get") {
			return scanAptHost(ctx, options, runPatchCommand)
		}
		var err error
		rep.Patches, err = scanLinuxPatches(ctx)
		return rep, err
	case "darwin":
		var err error
		rep.Patches, err = scanDarwinPatches(ctx)
		return rep, err
	default:
		return rep, fmt.Errorf("patch scanning is unsupported on %s", runtime.GOOS)
	}
}

// newPatchReport is an empty native report. Only the Windows scan tells feature
// updates apart, so only its report says so.
func newPatchReport(goos, requestID string) protocol.PatchReportMsg {
	return protocol.PatchReportMsg{OS: goos, RequestID: requestID, ScanMode: protocol.PatchScanNative,
		ClassifiesUpgrades: goos == "windows"}
}

// scanAptHost scans an APT host. The report echoes the request and claims a
// refreshed catalog only when one was asked for and the refresh succeeded; the
// server checks that claim against its own request again.
func scanAptHost(ctx context.Context, options protocol.PatchScanMsg, run patchCommandRunner) (protocol.PatchReportMsg, error) {
	rep := protocol.PatchReportMsg{OS: "linux", RequestID: options.RequestID, ScanMode: protocol.PatchScanCached}
	var err error
	rep.Patches, err = scanAptWithRunner(ctx, options.RefreshMetadata, run, "")
	if err == nil && options.RefreshMetadata {
		rep.ScanMode = protocol.PatchScanRefreshed
	}
	return rep, err
}

const wuaScanPS = `$ErrorActionPreference='Stop'
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
$out = @()
foreach ($u in $r.Updates) {
  $kbs = @(); foreach ($k in $u.KBArticleIDs) { $kbs += "KB$k" }
  $cats = @(); $cids = @(); foreach ($c in $u.Categories) { $cats += $c.Name; $cids += $c.CategoryID }
  $id = if ($kbs.Count) { $kbs[0] } else { $u.Identity.UpdateID }
  $out += [pscustomobject]@{
    identifier = $id
    title      = $u.Title
    severity   = $u.MsrcSeverity
    categories = ($cats -join ',')
    categoryIds = ($cids -join ',')
    kb         = ($kbs -join ',')
    reboot     = ($u.InstallationBehavior.RebootBehavior -eq 1)
  }
}
$out | ConvertTo-Json -Compress`

func scanWindowsPatches(ctx context.Context) ([]protocol.PatchItem, error) {
	out, err := agentPowerShell(ctx, wuaScanPS)
	if err != nil {
		return nil, fmt.Errorf("windows update scan: %w", err)
	}
	return parseWindowsPatchOutput(out)
}

// parseWindowsPatchOutput reads the scan's JSON, already decoded to text by
// agentPowerShell: handing PowerShell's raw bytes to encoding/json replaced
// accented characters with U+FFFD, and decoding them in the wrong page turned
// "Atualização de Segurança" into "Atualiza‡Æo de Seguran‡a".
func parseWindowsPatchOutput(out string) ([]protocol.PatchItem, error) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		trimmed = "[" + trimmed + "]"
	}
	var arr []struct {
		Identifier, Title, Severity, Categories, KB string
		CategoryIDs                                 string `json:"categoryIds"`
		Reboot                                      bool
	}
	if json.Unmarshal([]byte(trimmed), &arr) != nil {
		return nil, fmt.Errorf("windows update scan returned invalid JSON")
	}
	var items []protocol.PatchItem
	for _, u := range arr {
		if u.Identifier == "" {
			continue
		}
		items = append(items, protocol.PatchItem{
			Identifier:     u.Identifier,
			Title:          u.Title,
			Classification: classifyWindows(u.Severity, u.Categories, u.CategoryIDs),
			KB:             u.KB,
			RebootRequired: u.Reboot,
		})
	}
	return items, nil
}

// Windows Update classification category IDs. They are the same on every
// endpoint, while a category's name comes back in the endpoint's display
// language: on a Portuguese Windows "Security Updates" reads "Atualizações de
// Segurança", so matching the English name missed it.
const (
	wuSecurityUpdatesID = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	wuUpgradesID        = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"
)

// classifyWindows maps an update to a classification. A feature update (the
// Upgrades classification, such as a new Windows 11 version) has no MSRC
// severity and used to fall through to "other", where a patch policy that
// auto-approves "other" would pick it up. It gets its own classification,
// which nothing approves automatically.
func classifyWindows(severity, categories, categoryIDs string) string {
	ids := strings.ToLower(categoryIDs)
	if strings.Contains(ids, wuUpgradesID) {
		return protocol.PatchUpgrade
	}
	if strings.Contains(ids, wuSecurityUpdatesID) || strings.Contains(strings.ToLower(categories), "security") {
		return protocol.PatchSecurity
	}
	switch strings.ToLower(severity) {
	case "critical":
		return protocol.PatchCritical
	case "important":
		return protocol.PatchImportant
	case "moderate":
		return protocol.PatchModerate
	case "low":
		return protocol.PatchOptional
	default:
		return protocol.PatchOther
	}
}

func scanLinuxPatches(ctx context.Context) ([]protocol.PatchItem, error) {
	if hasCmd("apt-get") {
		return scanAptPatches(ctx)
	}
	if hasCmd("dnf") {
		return scanDnfPatches(ctx)
	}
	return nil, fmt.Errorf("no supported Linux package manager found")
}

func hasCmd(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// scanAptPatches parses `apt-get -s upgrade`'s "Inst" lines. Security is inferred
// from the package origin suite (…-security).
func scanAptPatches(ctx context.Context) ([]protocol.PatchItem, error) {
	return scanAptWithRunner(ctx, false, runPatchCommand, "")
}

func parseAptUpgrade(out string) []protocol.PatchItem {
	var items []protocol.PatchItem
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		// Inst <pkg> [old] (<newver> <origin...> [arch])
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pkg := fields[1]
		ver, origin := "", line
		if i := strings.Index(line, "("); i >= 0 {
			inner := strings.Trim(line[i+1:], ") ")
			fs := strings.Fields(inner)
			if len(fs) > 0 {
				ver = fs[0]
			}
			origin = inner
		}
		class := protocol.PatchOther
		if strings.Contains(strings.ToLower(origin), "security") {
			class = protocol.PatchSecurity
		}
		items = append(items, protocol.PatchItem{
			Identifier: pkg, Title: pkg + " " + ver, Classification: class, Version: ver,
		})
	}
	return items
}

// scanDnfPatches parses `dnf -q updateinfo list` (advisory type/severity pkg).
func scanDnfPatches(ctx context.Context) ([]protocol.PatchItem, error) {
	out, err := exec.CommandContext(ctx, "dnf", "-q", "updateinfo", "list", "--available").Output()
	if err != nil {
		return nil, fmt.Errorf("dnf patch scan: %w", err)
	}
	return parseDnfUpdateinfo(string(out)), nil
}

func parseDnfUpdateinfo(out string) []protocol.PatchItem {
	var items []protocol.PatchItem
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		advisory, typ, pkg := fields[0], fields[1], fields[len(fields)-1]
		items = append(items, protocol.PatchItem{
			Identifier:     pkg,
			Title:          pkg + " (" + advisory + ")",
			Classification: classifyDnf(typ),
		})
	}
	return items
}

func classifyDnf(typ string) string {
	t := strings.ToLower(typ)
	switch {
	case strings.Contains(t, "critical"):
		return protocol.PatchCritical
	case strings.Contains(t, "important"):
		return protocol.PatchImportant
	case strings.Contains(t, "moderate"):
		return protocol.PatchModerate
	case strings.Contains(t, "sec"):
		return protocol.PatchSecurity
	case strings.Contains(t, "bugfix"):
		return protocol.PatchOptional
	default:
		return protocol.PatchOther
	}
}

// softwareUpdate runs macOS's softwareupdate and returns what it printed. It is
// a variable so the tests can stand in for it.
var softwareUpdate = func(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/usr/sbin/softwareupdate", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	return installOutput(cmd)
}

func scanDarwinPatches(ctx context.Context) ([]protocol.PatchItem, error) {
	items, _, err := listDarwinUpdates(ctx)
	return items, err
}

type darwinAction int

const (
	darwinNone darwinAction = iota
	darwinRestart
	darwinShutdown
)

func listDarwinUpdates(ctx context.Context) ([]protocol.PatchItem, map[string]darwinAction, error) {
	out, err := softwareUpdate(ctx, "-l")
	if err != nil {
		return nil, nil, fmt.Errorf("macOS softwareupdate scan: %w", err)
	}
	items, actions := parseSoftwareUpdateList(string(out))
	return items, actions, nil
}

// Match the Action field only. An update title can also mention a restart.
var darwinActionField = regexp.MustCompile(`(?i)(?:^|,)\s*Action:\s*(restart|shut down)\s*(?:,|$)`)

func parseSoftwareUpdateList(out string) ([]protocol.PatchItem, map[string]darwinAction) {
	actions := make(map[string]darwinAction)
	var items []protocol.PatchItem
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "* Label:") {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(l, "* Label:"))
		title, version, action := label, "", darwinNone
		if i+1 < len(lines) {
			det := lines[i+1]
			title, version = protocol.SoftwareUpdateTitle(det)
			if m := darwinActionField.FindStringSubmatch(det); m != nil {
				action = darwinRestart
				if strings.EqualFold(m[1], "shut down") {
					action = darwinShutdown
				}
			}
		}
		class := protocol.PatchOther
		if strings.Contains(strings.ToLower(title), "security") {
			class = protocol.PatchSecurity
		}
		actions[label] = max(actions[label], action)
		items = append(items, protocol.PatchItem{
			Identifier: label, Title: title, Classification: class, RebootRequired: action == darwinRestart, Version: version,
		})
	}
	return items, actions
}

// ---------- install ----------

const (
	// patchInstallTimeout bounds one install request.
	patchInstallTimeout = 45 * time.Minute
	// featureUpdateInstallTimeout bounds a request that carries only Windows
	// feature updates: 5 to 7 GB to download, then an install before the restart
	// that finishes it. Windows Update runs that install at low priority, and
	// Microsoft allows up to 4 hours for it alone (the maximum run time it
	// suggests for feature updates in Configuration Manager); the download comes
	// on top. Within 45 minutes one often did not finish.
	featureUpdateInstallTimeout = 6 * time.Hour
)

// installTimeout is how long the agent lets a request's install run.
func installTimeout(m protocol.PatchInstallMsg) time.Duration {
	if m.FeatureUpdates {
		return featureUpdateInstallTimeout
	}
	return patchInstallTimeout
}

// installPatches installs explicit server-approved patch identifiers and returns
// per-patch results plus whether a reboot is now required. Empty identifiers are
// rejected so no OS package manager can interpret them as "install everything".
func installPatches(identifiers []string) ([]protocol.PatchResultItem, bool) {
	return installRequested(protocol.PatchInstallMsg{Identifiers: identifiers})
}

// installRequested is installPatches for one server request: a request marked
// as feature updates gets their time limit, and on Windows only such a request
// may install one.
func installRequested(m protocol.PatchInstallMsg) ([]protocol.PatchResultItem, bool) {
	identifiers, timeout := m.Identifiers, installTimeout(m)
	if len(identifiers) == 0 {
		return nil, false
	}
	ids, refused := splitPatchIdentifiers(runtime.GOOS, identifiers)
	// Nothing well-formed left: never reach a package manager, which would read
	// an empty list as "install everything".
	if len(ids) == 0 {
		return refused, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var results []protocol.PatchResultItem
	var reboot bool
	switch runtime.GOOS {
	case "windows":
		results, reboot = installWindowsPatches(ctx, ids, m.FeatureUpdates)
	case "linux":
		results, reboot = installLinuxPatches(ctx, ids)
	case "darwin":
		results, reboot = installDarwinPatches(ctx, ids)
	}
	markTimedOut(results, ctx.Err(), timeout)
	return append(results, refused...), reboot
}

// markTimedOut says so on the failed results of an install that ran out of
// time. The package manager is stopped then, and what it reports ("exit
// status 1") does not tell an operator that the limit was reached.
func markTimedOut(results []protocol.PatchResultItem, ctxErr error, timeout time.Duration) {
	if !errors.Is(ctxErr, context.DeadlineExceeded) {
		return
	}
	limit := fmt.Sprintf("%d minutes", int(timeout.Minutes()))
	if timeout >= 2*time.Hour && timeout%time.Hour == 0 {
		limit = fmt.Sprintf("%d hours", int(timeout.Hours()))
	}
	for i := range results {
		if results[i].Success {
			continue
		}
		msg := "the install did not finish within " + limit
		if results[i].Error != "" {
			msg += ": " + results[i].Error
		}
		results[i].Error = msg
	}
}

var (
	windowsPatchID = regexp.MustCompile(`^(KB[0-9]{1,10}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)
	linuxPatchID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:_~@-]{0,254}$`)
)

// validPatchIdentifier reports whether id has the shape this platform's scan
// produces: a KB number or update GUID on Windows (it is placed in a PowerShell
// script), a package name on Linux, a softwareupdate label on macOS. The server
// only sends identifiers this agent reported and an operator approved; this is
// the agent's own check that none can become an option or a script fragment.
func validPatchIdentifier(goos, id string) bool {
	switch goos {
	case "windows":
		return windowsPatchID.MatchString(id)
	case "linux":
		return linuxPatchID.MatchString(id)
	default:
		if id == "" || len(id) > 256 || strings.HasPrefix(id, "-") {
			return false
		}
		for _, r := range id {
			if unicode.IsControl(r) {
				return false
			}
		}
		return true
	}
}

// splitPatchIdentifiers separates the identifiers to install from those
// refused, each refusal reported as a failed result.
func splitPatchIdentifiers(goos string, identifiers []string) ([]string, []protocol.PatchResultItem) {
	var ids []string
	var refused []protocol.PatchResultItem
	for _, id := range identifiers {
		if validPatchIdentifier(goos, id) {
			ids = append(ids, id)
			continue
		}
		log.Printf("patch identifier refused: not a valid %s patch identifier", goos)
		refused = append(refused, protocol.PatchResultItem{Identifier: id, Error: "refused: not a valid patch identifier"})
	}
	return ids, refused
}

// uniformResult marks every requested identifier success/failure (used by the
// package managers, which report a single overall exit code). A failed install
// never asks for a restart.
func uniformResult(ids []string, ok bool, reboot bool, errMsg string) ([]protocol.PatchResultItem, bool) {
	var res []protocol.PatchResultItem
	for _, id := range ids {
		item := protocol.PatchResultItem{Identifier: id, Success: ok, RebootRequired: ok && reboot}
		if !ok {
			item.Error = errMsg
		}
		res = append(res, item)
	}
	return res, ok && reboot
}

// wuaInstallPS installs the requested updates through the Windows Update Agent
// and prints one result per requested identifier as a JSON array. A failed
// update says why, in a stable form the server can read:
//
//	wua install: Failed (result 4, hresult 0x80240022); download: Succeeded (result 2, hresult 0x00000000)
//	wua download: Failed (result 4, hresult 0x80240022)
//	wua search failed (hresult 0x8024402C): <the exception's message>
//	not offered: Windows Update did not return this update (...)
//
// Result codes are the WUA OperationResultCode values (2 = succeeded). The
// licence terms of each requested update are accepted first: without that a
// feature update is refused before it starts, with no HResult to report. An
// exception no longer fails the whole program with "exit status 1": it is
// recorded, with its HResult and the stage it happened in, against every
// update that has no result yet.
//
// The script checks each update's category itself: a feature update (the
// Upgrades category) in a request not marked for them is refused before its
// licence terms are accepted and before its download. The server marks a
// request only for updates a person approved, going by the classification in
// its catalog. The device goes by the update it is about to install.
const wuaInstallPS = `$ErrorActionPreference='Stop'
$want = @('__IDS__'.Split(',') | Where-Object { $_ })
$featureUpdates = __FEATURE_UPDATES__
$results = @()
function Hx($h) { '0x{0:X8}' -f [int]$h }
function Outcome($r) { "$(Rc $r.ResultCode) (result $([int]$r.ResultCode), hresult $(Hx $r.HResult))" }
# PowerShell may wrap the exception of a method call in one with a code of its
# own (0x80131501): report the original's.
function Threw($stage, $x) { $x = $x.GetBaseException(); "wua $stage failed (hresult $(Hx $x.HResult)): " + ($x.Message -replace '\s+', ' ').Trim() }
function Rc($c) { switch ([int]$c) { 0 {'NotStarted'} 1 {'InProgress'} 2 {'Succeeded'} 3 {'SucceededWithErrors'} 4 {'Failed'} 5 {'Aborted'} default {"code $c"} } }
$stage = 'search'
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  $map = @{}
  $left = @{} # why a requested update that was found is not installed
  foreach ($u in $r.Updates) {
    $id = if ($u.KBArticleIDs.Count) { "KB" + $u.KBArticleIDs.Item(0) } else { $u.Identity.UpdateID }
    if ($want -contains $id) {
      $upgrade = $false
      foreach ($c in $u.Categories) { if ($c.CategoryID -eq '` + wuUpgradesID + `') { $upgrade = $true } }
      if ($upgrade -and -not $featureUpdates) { $left[$id] = '` + wuaUpgradeRefused + `'; continue }
      # Feature updates (e.g. a new Windows 11 version) carry licence terms. The
      # installer refuses an update whose terms are not accepted, before it
      # starts and without an HResult, so accept them for the updates a person
      # or patch policy approved (this list), as WSUS does on approval.
      try {
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
      } catch { $left[$id] = Threw 'licence terms' $_.Exception; continue }
      [void]$coll.Add($u); $map[$u.Identity.UpdateID]=$id
    }
  }
  foreach ($w in $want) {
    if (-not ($map.Values -contains $w)) {
      $e = 'not offered: Windows Update did not return this update (already installed, superseded or hidden)'
      if ($left.ContainsKey($w)) { $e = $left[$w] }
      $results += [pscustomobject]@{ identifier=$w; success=$false; reboot=$false; error=$e }
    }
  }
  if ($coll.Count -gt 0) {
    $stage = 'download'
    $dl = $s.CreateUpdateDownloader(); $dl.Updates=$coll; $dr = $dl.Download()
    # The installer gets only what was downloaded: with nothing to install it
    # throws, and the reason the download failed would be lost.
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    $got = @()
    for ($i=0; $i -lt $coll.Count; $i++) {
      $u = $coll.Item($i); $d = $dr.GetUpdateResult($i)
      if ($u.IsDownloaded) { [void]$ready.Add($u); $got += $d; continue }
      $results += [pscustomobject]@{ identifier=$map[$u.Identity.UpdateID]; success=$false; reboot=$false; error="wua download: $(Outcome $d)" }
    }
    $stage = 'install'
    if ($ready.Count -gt 0) {
      $inst = $s.CreateUpdateInstaller(); $inst.Updates=$ready; $ir = $inst.Install()
      $reboot = [bool]$ir.RebootRequired
      for ($i=0; $i -lt $ready.Count; $i++) {
        $u = $ready.Item($i); $x = $ir.GetUpdateResult($i)
        $ok = ([int]$x.ResultCode -eq 2)
        $e = ''
        if (-not $ok) { $e = "wua install: $(Outcome $x); download: $(Outcome $got[$i])" }
        $results += [pscustomobject]@{ identifier=$map[$u.Identity.UpdateID]; success=$ok; reboot=($ok -and $reboot); error=$e }
      }
    }
  }
} catch {
  $e = Threw $stage $_.Exception
  $done = @($results | ForEach-Object { $_.identifier })
  foreach ($w in $want) {
    if (-not ($done -contains $w)) { $results += [pscustomobject]@{ identifier=$w; success=$false; reboot=$false; error=$e } }
  }
}
ConvertTo-Json -InputObject @($results) -Compress`

// wuaUpgradeRefused is the error of a feature update the agent refused.
const wuaUpgradeRefused = "refused: a Windows feature update installs only once a person approves it. Scan the device again, then approve the feature update"

// windowsInstallScript is wuaInstallPS for one request. The identifiers were
// checked against windowsPatchID, so they cannot leave their quotes.
func windowsInstallScript(ids []string, featureUpdates bool) string {
	allowed := "$false"
	if featureUpdates {
		allowed = "$true"
	}
	return strings.NewReplacer("__IDS__", strings.Join(ids, ","), "__FEATURE_UPDATES__", allowed).Replace(wuaInstallPS)
}

func installWindowsPatches(ctx context.Context, ids []string, featureUpdates bool) ([]protocol.PatchResultItem, bool) {
	out, err := agentPowerShell(ctx, windowsInstallScript(ids, featureUpdates))
	if err != nil {
		return uniformResult(ids, false, false, "wua install failed: "+err.Error())
	}
	return parseWUAInstall(out, ids)
}

// wuaNoResult is the error of a requested update the install script printed no
// result for.
const wuaNoResult = "wua: no result for this update"

// parseWUAInstall reads wuaInstallPS's output. Every requested identifier gets
// a result: one the output leaves out is reported failed, so it never waits on
// the server for a result that will not come.
func parseWUAInstall(out string, ids []string) ([]protocol.PatchResultItem, bool) {
	trimmed := strings.TrimSpace(out)
	if strings.HasPrefix(trimmed, "{") {
		trimmed = "[" + trimmed + "]"
	}
	var arr []struct {
		Identifier string
		Success    bool
		Reboot     bool
		Error      string
	}
	if trimmed != "" && json.Unmarshal([]byte(trimmed), &arr) != nil {
		return uniformResult(ids, false, false, "wua: bad result json")
	}
	var res []protocol.PatchResultItem
	reboot := false
	seen := map[string]bool{}
	for _, r := range arr {
		if r.Reboot {
			reboot = true
		}
		item := protocol.PatchResultItem{Identifier: r.Identifier, Success: r.Success, RebootRequired: r.Reboot}
		if !r.Success {
			item.Error = strings.TrimSpace(r.Error)
			if item.Error == "" {
				item.Error = "install failed"
			}
		}
		seen[r.Identifier] = true
		res = append(res, item)
	}
	for _, id := range ids {
		if !seen[id] {
			res = append(res, protocol.PatchResultItem{Identifier: id, Error: wuaNoResult})
		}
	}
	return res, reboot
}

// installOutput runs a package manager and returns its output. A program it
// started, such as a service a package restarted, may keep the output open
// after it ends. Waiting for that one would hold the device's scans, installs
// and restarts for good.
func installOutput(cmd *exec.Cmd) ([]byte, error) {
	cmd.WaitDelay = scriptOutputWait
	out, err := cmd.CombinedOutput()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // it succeeded; only its output stayed open
	}
	return out, err
}

func installLinuxPatches(ctx context.Context, ids []string) ([]protocol.PatchResultItem, bool) {
	if hasCmd("apt-get") {
		args := []string{"-y", "-o", "Dpkg::Options::=--force-confold"}
		if len(ids) == 0 {
			args = append(args, "upgrade")
		} else {
			args = append(args, "install", "--only-upgrade")
			args = append(args, ids...)
		}
		cmd := exec.CommandContext(ctx, "apt-get", args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		out, err := installOutput(cmd)
		return uniformResult(ids, err == nil, fileExists("/var/run/reboot-required"), errOut(err, out))
	}
	if hasCmd("dnf") {
		args := append([]string{"-y", "upgrade"}, ids...)
		out, err := installOutput(exec.CommandContext(ctx, "dnf", args...))
		reboot := exec.CommandContext(ctx, "dnf", "-q", "needs-restarting", "-r").Run() != nil
		return uniformResult(ids, err == nil, reboot, errOut(err, out))
	}
	return uniformResult(ids, false, false, "no supported package manager")
}

// darwinListTimeout bounds the list read before an install, so that a stuck
// softwareupdate does not use up the time the install has.
const darwinListTimeout = 5 * time.Minute

// The installer can announce an action even if the list omitted the label.
func darwinInstallAction(out []byte) darwinAction {
	msg := strings.ToLower(string(out))
	switch {
	case strings.Contains(msg, "your computer must shut down"), strings.Contains(msg, "please call halt(8)"):
		return darwinShutdown
	case strings.Contains(msg, "requires that you restart your computer"), strings.Contains(msg, "please restart immediately"):
		return darwinRestart
	default:
		return darwinNone
	}
}

// Install only approved labels. softwareupdate reports a single exit status
// for the entire invocation, so keep each result independent. Known ordinary
// updates run first, before any that may stop at an Apple silicon prompt.
func installDarwinPatches(ctx context.Context, ids []string) ([]protocol.PatchResultItem, bool) {
	if len(ids) == 0 {
		return nil, false
	}
	listCtx, cancel := context.WithTimeout(ctx, darwinListTimeout)
	_, actions, listErr := listDarwinUpdates(listCtx)
	cancel()
	if listErr != nil {
		log.Printf("patch install: %v; assuming the updates need a restart", listErr)
	}
	var ordinary, deferred []string
	for _, id := range ids {
		if action, listed := actions[id]; listed && action == darwinNone {
			ordinary = append(ordinary, id)
		} else {
			deferred = append(deferred, id)
		}
	}
	var results []protocol.PatchResultItem
	var reboot, manualShutdown bool
	for _, id := range append(ordinary, deferred...) {
		item := protocol.PatchResultItem{Identifier: id}
		switch {
		case ctx.Err() != nil:
			item.Error = ctx.Err().Error()
		case actions[id] == darwinShutdown:
			// The agent can restart a Mac but cannot finish a shutdown update.
			item.Error = "Manual update required: install this update on the Mac and shut down when prompted."
		default:
			out, err := softwareUpdate(ctx, "-i", id)
			action := darwinInstallAction(out)
			switch {
			case err != nil:
				item.Error = errOut(err, out)
			case action == darwinShutdown:
				// Staged successfully, but a reboot cannot complete it. Keep it
				// visible as incomplete until the operator shuts down and rescans.
				manualShutdown = true
				item.Error = "Manual shutdown required: shut down the Mac to finish this update, then scan again."
			default:
				item.Success = true
				item.RebootRequired = listErr != nil || actions[id] == darwinRestart || action == darwinRestart
				reboot = reboot || item.RebootRequired
			}
		}
		results = append(results, item)
	}
	// A restart for another label in this dispatch cannot substitute for a
	// pending manual shutdown.
	return results, reboot && !manualShutdown
}

func errOut(err error, out []byte) string {
	if err == nil {
		return ""
	}
	msg := strings.TrimSpace(string(out))
	if len(msg) > 800 {
		msg = msg[len(msg)-800:]
	}
	if msg == "" {
		return err.Error()
	}
	return msg
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// countPatchInstall tracks the install requests that hold back a self-update.
func (a *agent) countPatchInstall(delta int) {
	a.mu.Lock()
	a.patchInstalls += delta
	a.mu.Unlock()
}

// handlePatchInstall runs an install request and reports the per-patch outcome.
func (a *agent) handlePatchInstall(m protocol.PatchInstallMsg) {
	a.countPatchInstall(1)
	defer a.countPatchInstall(-1)
	a.patchMu.Lock()
	defer a.patchMu.Unlock()
	if len(m.Identifiers) == 0 {
		log.Printf("patch install %s rejected: explicit approved identifiers are required", m.RequestID)
		return
	}
	results, reboot := installRequested(m)
	// Patch results have no outbox: one queued while the connection is down
	// would be lost, and an install of hours often outlives a connection.
	if !a.waitConnected() {
		return
	}
	a.queue(protocol.MsgPatchResult, protocol.PatchResultMsg{
		RequestID: m.RequestID, Results: results, RebootRequired: reboot,
	})
}

func (a *agent) runPatchScan(options protocol.PatchScanMsg) {
	if !a.patchMu.TryLock() {
		a.queue(protocol.MsgPatchReport, protocol.PatchReportMsg{OS: runtime.GOOS, RequestID: options.RequestID, Error: "busy", ErrorCode: "busy"})
		return
	}
	defer a.patchMu.Unlock()
	scan := a.patchScanner
	if scan == nil {
		scan = scanPatches
	}
	report, err := scan(options)
	if err != nil {
		report.ErrorCode = protocol.SafePatchScanError(patchScanError(err, "scan_failed").Error())
		report.Error = report.ErrorCode
	}
	a.queue(protocol.MsgPatchReport, report)
}

func (a *agent) handlePatchReboot(m protocol.RebootMsg) {
	a.patchMu.Lock()
	defer a.patchMu.Unlock()
	rebootHost(m.DelaySeconds)
}

// ---------- reboot ----------

func rebootHost(delaySeconds int) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("shutdown", "/r", "/t", strconv.Itoa(delaySeconds), "/c", "OpenRMM patch reboot").Start()
	default:
		mins := delaySeconds / 60
		when := "now"
		if mins > 0 {
			when = "+" + strconv.Itoa(mins)
		}
		_ = exec.Command("shutdown", "-r", when).Start()
	}
}
