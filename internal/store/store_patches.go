package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/protocol"
)

// ===================== Patch management =====================

// agentScope builds a WHERE fragment selecting the agents covered by a scope
// (”=global -> all agents; agent|group|site|client). Aliased to `a` (agents) joined
// to `sites s` when needed by the caller's query; here we use subqueries so it
// works standalone against agent_patches.agent_id.
func agentScopeClause(scopeType, scopeID string, n int) (string, []any) {
	switch scopeType {
	case "agent":
		return fmt.Sprintf("agent_id = $%d", n), []any{scopeID}
	case "group":
		return fmt.Sprintf("agent_id IN (SELECT id FROM agents WHERE group_id = $%d)", n), []any{scopeID}
	case "site":
		return fmt.Sprintf("agent_id IN (SELECT id FROM agents WHERE site_id = $%d)", n), []any{scopeID}
	case "client":
		return fmt.Sprintf("agent_id IN (SELECT a.id FROM agents a JOIN sites s ON s.id=a.site_id WHERE s.client_id = $%d)", n), []any{scopeID}
	default: // global
		return "TRUE", nil
	}
}

// recordedDecisionSQL evaluates expr on "pa", the recorded decision that governs
// a patch on a device: the most specific of the device, department, site, client
// and global ones. It is NULL when nobody decided. agentID and patchID are SQL
// expressions.
func recordedDecisionSQL(expr, agentID, patchID string) string {
	return `(
	SELECT ` + expr + `
	FROM patch_approvals pa
	LEFT JOIN agents da ON da.id = ` + agentID + `
	LEFT JOIN sites ds ON ds.id = da.site_id
	WHERE pa.patch_id = ` + patchID + ` AND (
	  pa.scope_type = ''
	  OR (pa.scope_type = 'agent'  AND lower(pa.scope_id) = da.id::text)
	  OR (pa.scope_type = 'group'  AND lower(pa.scope_id) = da.group_id::text)
	  OR (pa.scope_type = 'site'   AND lower(pa.scope_id) = da.site_id::text)
	  OR (pa.scope_type = 'client' AND lower(pa.scope_id) = ds.client_id::text))
	ORDER BY CASE pa.scope_type WHEN 'agent' THEN 0 WHEN 'group' THEN 1 WHEN 'site' THEN 2 WHEN 'client' THEN 3 ELSE 4 END
	LIMIT 1)`
}

// decisionStatusOf is the agent_patches status the recorded decisions call for:
// 'approved' or 'excluded', or 'missing' when there is none. A decision is
// recorded once, but devices keep reporting the patch after it: one that reports
// it for the first time, or again after an install, has to land in the state the
// decision set, not back in 'missing' as if nobody had decided.
func decisionStatusOf(agentID, patchID string) string {
	return `COALESCE(` + recordedDecisionSQL(`CASE pa.decision WHEN 'decline' THEN 'excluded' ELSE 'approved' END`, agentID, patchID) + `, 'missing')`
}

var (
	// decisionStatusSQL is decisionStatusOf for one device ($1 agent id) and one
	// patch ($2 patch id).
	decisionStatusSQL = decisionStatusOf("$1", "$2")

	// explicitlyApprovedSQL is true when the decision that governs the
	// agent_patches row "ap" is an approval a person recorded. Automatic approval
	// only sets the row's status and records no decision, so a feature update
	// approved that way is never installed: it must be approved explicitly.
	explicitlyApprovedSQL = `COALESCE(` + recordedDecisionSQL(`pa.decision = 'approve' AND pa.source = 'manual'`, "ap.agent_id", "ap.patch_id") + `, false)`

	// declinedSQL is true when the decision that governs the agent_patches row
	// "ap" is a decline. The row's status says so too, except when the decision
	// came to cover the device after the status was set and the two have not met
	// yet, as in a move while the device was reporting its patches.
	declinedSQL = `COALESCE(` + recordedDecisionSQL(`pa.decision = 'decline'`, "ap.agent_id", "ap.patch_id") + `, false)`

	// installableSQL is true for an approved agent_patches row "ap" of patch "p"
	// that may be installed: any patch that is not declined for the device, but a
	// feature update only on a person's approval (see explicitlyApprovedSQL).
	installableSQL = `(CASE WHEN p.classification = '` + models.PatchClassUpgrade + `' THEN ` + explicitlyApprovedSQL + ` ELSE NOT ` + declinedSQL + ` END)`

	// automaticFeatureUpdateSQL is true for an agent_patches row "ap" of patch "p"
	// that holds a feature update a policy approved while an older agent still
	// reported it as "other". No person approved it, so it counts as undecided.
	automaticFeatureUpdateSQL = `(ap.status = 'approved' AND p.classification = '` + models.PatchClassUpgrade + `' AND NOT ` + explicitlyApprovedSQL + `)`
)

// UpsertPatchReport stores an agent's current set of missing patches: it upserts
// the catalog, puts each newly reported patch in the state its recorded decision
// calls for (approved, excluded, or missing when undecided), keeps the approved/
// excluded/failed state of patches already known. Only a correlated refreshed
// or native report clears patches no longer reported. Successful reconciliation
// and its attempt state commit together; failed/stale reports never erase rows.
func (s *Store) UpsertPatchReport(ctx context.Context, agentID string, rep *protocol.PatchReportMsg) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Insert before locking also serializes a first legacy report and reservation.
	if _, err = tx.Exec(ctx, `INSERT INTO agent_patch_scan_state(agent_id) VALUES($1) ON CONFLICT DO NOTHING`, agentID); err != nil {
		return err
	}
	state, dbNow, err := readPatchScanState(tx.QueryRow(ctx, `SELECT `+patchScanStateCols+` FROM agent_patch_scan_state WHERE agent_id=$1 FOR UPDATE`, agentID))
	if err != nil {
		return err
	}
	live := state.Status == "pending" && state.Deadline != nil && dbNow.Before(*state.Deadline)
	if rep.RequestID != "" {
		if state.RequestID != rep.RequestID || state.Status != "pending" {
			return nil
		}
		if !live {
			if _, err = tx.Exec(ctx, `UPDATE agent_patch_scan_state SET status='timed_out',error_code='timeout',deadline=NULL,consecutive_failures=consecutive_failures+1 WHERE agent_id=$1`, agentID); err != nil {
				return err
			}
			if err = recordPatchScanFailure(ctx, tx, agentID, "timeout"); err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
	}
	// An agent older than request IDs scans only when asked and never echoes
	// the ID, so its report is the answer to the pending request. It completes
	// that request as a legacy scan: inventory is kept current, freshness is
	// never claimed, and the agent does not fall into timeout backoff.
	// Current agents always echo the ID.
	answersPending := rep.RequestID != "" || live
	mode := rep.ScanMode
	if rep.RequestID == "" {
		mode = protocol.PatchScanLegacy
	}
	switch mode {
	case protocol.PatchScanCached, protocol.PatchScanNative, protocol.PatchScanRefreshed:
	default:
		mode = protocol.PatchScanLegacy
	}
	code := protocol.SafePatchScanError(rep.ErrorCode)
	if code == "" && rep.Error != "" {
		code = protocol.SafePatchScanError(rep.Error)
	}
	if code == "" && state.RefreshMetadata && rep.RequestID != "" && mode != protocol.PatchScanRefreshed && mode != protocol.PatchScanNative {
		code = "refresh_unverified"
	}
	if mode == protocol.PatchScanRefreshed && (!state.RefreshMetadata || rep.RequestID == "") {
		mode = protocol.PatchScanCached
	}
	if code != "" {
		// A failed attempt applies nothing, so scan_mode stays the source of the
		// findings still on record. A busy agent's refusal never scanned at all;
		// it must not relabel a native or refreshed inventory as legacy.
		if _, err = tx.Exec(ctx, `UPDATE agent_patch_scan_state SET status='failed',deadline=NULL,error_code=$2,
   last_attempt=CASE WHEN $3 THEN last_attempt ELSE now() END,consecutive_failures=consecutive_failures+1 WHERE agent_id=$1`, agentID, code, answersPending); err != nil {
			return err
		}
		// Only the answer to a scan the server asked for: an agent may report
		// as often as it likes.
		if answersPending {
			if err = recordPatchScanFailure(ctx, tx, agentID, code); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}
	authoritative := mode == protocol.PatchScanRefreshed || mode == protocol.PatchScanNative

	seen := make([]string, 0, len(rep.Patches))
	for _, p := range rep.Patches {
		if rep.OS == "darwin" {
			// Agents without the parser fix send softwareupdate's whole detail line as
			// the title ("Title: macOS 27.2.1, Version: 27.2.1, Size: ...").
			if title, version := protocol.SoftwareUpdateTitle(p.Title); title != "" {
				p.Title = title
				if p.Version == "" {
					p.Version = version
				}
			}
		}
		class := normalizeClass(p.Classification)
		if class == models.PatchClassUpgrade && rep.OS != "windows" {
			class = models.PatchClassOther // only Windows has feature updates
		}
		var patchID string
		err := tx.QueryRow(ctx, `
			INSERT INTO patches (id, os, identifier, title, classification, kb, cves, reboot_required, first_seen, last_seen)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now(), now())
			ON CONFLICT (os, identifier) DO UPDATE SET
			    title=CASE WHEN $9 OR patches.title='' OR (patches.os='darwin' AND patches.title LIKE 'Title: %') THEN EXCLUDED.title ELSE patches.title END,
                classification=CASE WHEN NOT $9 AND patches.classification IN ('security','critical') THEN patches.classification
                                    WHEN patches.classification='upgrade' AND EXCLUDED.classification='other' AND NOT $10 THEN 'upgrade'
                                    ELSE EXCLUDED.classification END,
                kb=CASE WHEN $9 OR patches.kb='' THEN EXCLUDED.kb ELSE patches.kb END,
                cves=CASE WHEN $9 OR cardinality(patches.cves)=0 THEN EXCLUDED.cves ELSE patches.cves END,
                reboot_required=CASE WHEN $9 THEN EXCLUDED.reboot_required ELSE patches.reboot_required OR EXCLUDED.reboot_required END,
                last_seen=now()
			RETURNING id`,
			newID(), rep.OS, p.Identifier, p.Title, class, p.KB, emptyToArr(p.CVEs), p.RebootRequired, authoritative, rep.ClassifiesUpgrades).Scan(&patchID)
		if err != nil {
			return err
		}
		seen = append(seen, patchID)
		// Upsert agent_patches without clobbering an approval/exclusion decision.
		// A patch still reported after an install, and one left 'missing' by a
		// server from before decisions applied to late reporters, go back to
		// what the decision says. So does one still approved where it is declined.
		if _, err := tx.Exec(ctx, `
			INSERT INTO agent_patches (agent_id, patch_id, status, available_version, detected_at)
			VALUES ($1,$2,`+decisionStatusSQL+`,$3, now())
			ON CONFLICT (agent_id, patch_id) DO UPDATE SET
			    available_version=CASE WHEN $4 OR agent_patches.available_version='' THEN EXCLUDED.available_version ELSE agent_patches.available_version END,
                status = CASE WHEN agent_patches.status='missing' OR ($4 AND agent_patches.status IN ('installed','installing'))
			                       OR (agent_patches.status='approved' AND EXCLUDED.status='excluded') THEN EXCLUDED.status
			                  ELSE agent_patches.status END,
			    detected_at = now(), error=CASE WHEN agent_patches.status='failed' THEN agent_patches.error ELSE '' END
            WHERE NOT $4 OR (
              (agent_patches.install_claimed_at IS NULL OR agent_patches.install_claimed_at < $5)
              AND (agent_patches.install_result_at IS NULL OR agent_patches.install_result_at < $5)
              AND (agent_patches.installed_at IS NULL OR agent_patches.installed_at < $5))`,
			agentID, patchID, p.Version, authoritative, state.LastAttempt); err != nil {
			return err
		}
	}
	// Only authoritative scans can establish that an omitted patch is resolved.
	if authoritative && len(seen) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM agent_patches WHERE agent_id=$1 AND patch_id <> ALL($2)
 AND (install_claimed_at IS NULL OR install_claimed_at < $3)
 AND (installed_at IS NULL OR installed_at < $3)
 AND (install_result_at IS NULL OR install_result_at < $3)`, agentID, seen, state.LastAttempt); err != nil {
			return err
		}
	} else if authoritative {
		if _, err := tx.Exec(ctx, `DELETE FROM agent_patches WHERE agent_id=$1
 AND (install_claimed_at IS NULL OR install_claimed_at < $2)
 AND (installed_at IS NULL OR installed_at < $2)
 AND (install_result_at IS NULL OR install_result_at < $2)`, agentID, state.LastAttempt); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE agents SET last_patch_scan=now() WHERE id=$1`, agentID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE agent_patch_scan_state SET status='succeeded',deadline=NULL,error_code='',scan_mode=$2,
 last_attempt=CASE WHEN $3 THEN last_attempt ELSE now() END,last_success=now(),
 last_metadata_refresh=CASE WHEN $2='refreshed' THEN now() ELSE last_metadata_refresh END,
 consecutive_failures=0 WHERE agent_id=$1`, agentID, mode, answersPending); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func normalizeClass(c string) string {
	switch c {
	case models.PatchClassSecurity, models.PatchClassCritical, models.PatchClassImportant,
		models.PatchClassModerate, models.PatchClassOptional, models.PatchClassUpgrade:
		return c
	default:
		return models.PatchClassOther
	}
}

func scanAgentPatch(rows interface {
	Scan(...any) error
}) (*models.AgentPatch, error) {
	var p models.AgentPatch
	if err := rows.Scan(&p.AgentID, &p.PatchID, &p.Status, &p.AvailableVer, &p.DetectedAt,
		&p.InstalledAt, &p.Error, &p.Hostname, &p.Identifier, &p.Title, &p.Classification,
		&p.KB, &p.CVEs, &p.RebootRequired); err != nil {
		return nil, err
	}
	return &p, nil
}

const agentPatchCols = `ap.agent_id, ap.patch_id, ap.status, ap.available_version, ap.detected_at,
	ap.installed_at, ap.error, a.hostname, p.identifier, p.title, p.classification, p.kb, p.cves, p.reboot_required`

// ListAgentPatches returns a device's patches joined with catalog metadata.
func (s *Store) ListAgentPatches(ctx context.Context, agentID string) ([]models.AgentPatch, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+agentPatchCols+`
		FROM agent_patches ap
		JOIN patches p ON p.id = ap.patch_id
		JOIN agents a ON a.id = ap.agent_id
		WHERE ap.agent_id=$1
		ORDER BY (p.classification='security') DESC, p.classification, p.title`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AgentPatch
	for rows.Next() {
		p, err := scanAgentPatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// PatchCatalogRow is a catalog entry with how many in-scope devices are in each
// state for it, and the approval those states add up to.
type PatchCatalogRow struct {
	models.Patch
	// MissingCount is every device that still needs the patch and was not
	// declined: pending, approved, installing or failed.
	MissingCount int `json:"missing_count"`
	// ApprovedCount is the devices where it is approved and waiting to install.
	ApprovedCount   int `json:"approved_count"`
	PendingCount    int `json:"pending_count"` // reported, nobody has decided
	InstallingCount int `json:"installing_count"`
	FailedCount     int `json:"failed_count"`
	InstalledCount  int `json:"installed_count"`
	DeclinedCount   int `json:"declined_count"` // declined (excluded) on the device
	// Approval is one of the PatchApproval* values.
	Approval string `json:"approval"`
	// OSVersion marks an update that installs a version of the operating
	// system (Patch.InstallsOSVersion): the console asks whom it is for.
	OSVersion bool `json:"os_version"`
	// FleetDecision is the decision recorded for every device: "approve",
	// "decline" or "" for none. ApprovedFor and DeclinedFor sum up the ones
	// recorded for a client, site, department or device. Approval covers only
	// the devices that report the patch, so these are what tells an approval
	// for one client from one for everybody.
	FleetDecision string             `json:"fleet_decision"`
	ApprovedFor   PatchDecisionScope `json:"approved_for"`
	DeclinedFor   PatchDecisionScope `json:"declined_for"`
	// WithoutDecisionCount is the devices past pending that no recorded
	// decision covers: a policy approved the patch there, or it was installed
	// already.
	WithoutDecisionCount int `json:"without_decision_count"`
}

// PatchDecisionScope counts the scopes a patch was approved (or declined) for,
// and names the scope when there is only one.
type PatchDecisionScope struct {
	Count int    `json:"count"`
	Name  string `json:"name,omitempty"`
	Where string `json:"where,omitempty"`
}

// What the devices of a catalog row add up to. Approved covers the devices
// where the patch is approved whatever the install did since (waiting,
// installing, failed, installed): the decision stands, and it was what used to
// vanish from the screen the moment an install was claimed.
const (
	PatchApprovalPending  = "pending"  // no device has a decision
	PatchApprovalApproved = "approved" // approved everywhere it is reported
	PatchApprovalDeclined = "declined" // declined everywhere it is reported
	PatchApprovalPartial  = "partial"  // a mix: some undecided, or approved here and declined there
)

func (r PatchCatalogRow) approvedTotal() int {
	return r.ApprovedCount + r.InstallingCount + r.FailedCount + r.InstalledCount
}

// catalogApproval derives the row's approval from its device counts.
func catalogApproval(r PatchCatalogRow) string {
	approved := r.approvedTotal()
	switch {
	case r.PendingCount > 0 && approved == 0 && r.DeclinedCount == 0:
		return PatchApprovalPending
	case r.PendingCount > 0 || (approved > 0 && r.DeclinedCount > 0):
		return PatchApprovalPartial
	case approved > 0:
		return PatchApprovalApproved
	case r.DeclinedCount > 0:
		return PatchApprovalDeclined
	default:
		return PatchApprovalPending
	}
}

// ValidPatchApprovalFilter reports whether f is a catalog filter PatchCatalog
// understands ("" lists everything).
func ValidPatchApprovalFilter(f string) bool {
	switch f {
	case "", PatchApprovalPending, PatchApprovalApproved, PatchApprovalDeclined:
		return true
	}
	return false
}

// matchesApprovalFilter keeps a row in a filtered catalog when at least one of
// its devices is in that state, so a patch approved for one client and
// declined for another is listed under both.
func matchesApprovalFilter(r PatchCatalogRow, f string) bool {
	switch f {
	case PatchApprovalPending:
		return r.PendingCount > 0
	case PatchApprovalApproved:
		return r.approvedTotal() > 0
	case PatchApprovalDeclined:
		return r.DeclinedCount > 0
	default:
		return true
	}
}

// PatchAllowedForUser reports whether a patch exists on any visible device.
func (s *Store) PatchAllowedForUser(ctx context.Context, userID, patchID string) (bool, error) {
	var ok bool
	if userID == "" {
		err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM patches WHERE id=$1)`, patchID).Scan(&ok)
		return ok, err
	}
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM agent_patches ap JOIN agents a ON a.id=ap.agent_id
		WHERE ap.patch_id=$2 AND (
		  NOT EXISTS (SELECT 1 FROM user_scopes WHERE user_id=$1)
		  OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id=$1 AND (
		    (us.scope_type='agent' AND us.scope_id=a.id)
		    OR (us.scope_type='group' AND us.scope_id=a.group_id)
		    OR (us.scope_type='site' AND us.scope_id=a.site_id)
		    OR (us.scope_type='client' AND us.scope_id=(SELECT si.client_id FROM sites si WHERE si.id=a.site_id)))))
		)`, userID, patchID).Scan(&ok)
	return ok, err
}

// PatchInstallsOSVersion is Patch.InstallsOSVersion for a patch id.
func (s *Store) PatchInstallsOSVersion(ctx context.Context, patchID string) (bool, error) {
	var p models.Patch
	err := s.pool.QueryRow(ctx, `SELECT os, identifier, classification FROM patches WHERE id=$1`, patchID).
		Scan(&p.OS, &p.Identifier, &p.Classification)
	return p.InstallsOSVersion(), err
}

// PatchDeviceRow is a device that has a patch, and whether the caller may
// decide on the patch for the device's whole client, site or department.
type PatchDeviceRow struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	ClientID string `json:"client_id"`
	Client   string `json:"client"`
	SiteID   string `json:"site_id"`
	Site     string `json:"site"`
	GroupID  string `json:"group_id"`
	Group    string `json:"group"`
	Status   string `json:"status"`
	// Declined is true when the patch was declined for this device by itself.
	Declined     bool `json:"declined"`
	DecideClient bool `json:"decide_client"`
	DecideSite   bool `json:"decide_site"`
	DecideGroup  bool `json:"decide_group"`
}

// PatchDevices lists the devices that have a patch, within the scope of a
// restricted user ("" for any other caller). It is what a decision on the patch
// reaches, so a person can see that before deciding.
func (s *Store) PatchDevices(ctx context.Context, userID, patchID string) ([]PatchDeviceRow, error) {
	where, args := ReportFilter{ScopeUserID: userID}.where()
	args = append(args, patchID)
	// The same rule as ScopeAllowedForUser, which checks the decision itself.
	decideClient, decideSite, decideGroup := "cl.id IS NOT NULL", "s.id IS NOT NULL", "g.id IS NOT NULL"
	if userID != "" {
		const unrestricted = `NOT EXISTS (SELECT 1 FROM user_scopes WHERE user_id=$1)`
		decideClient += ` AND (` + unrestricted + ` OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id=$1
			AND us.scope_type='client' AND us.scope_id=cl.id))`
		decideSite += ` AND (` + unrestricted + ` OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id=$1
			AND ((us.scope_type='site' AND us.scope_id=s.id) OR (us.scope_type='client' AND us.scope_id=cl.id))))`
		decideGroup += ` AND (` + unrestricted + ` OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id=$1
			AND ((us.scope_type='group' AND us.scope_id=g.id) OR (us.scope_type='site' AND us.scope_id=g.site_id)
			  OR (us.scope_type='client' AND us.scope_id=(SELECT gs.client_id FROM sites gs WHERE gs.id=g.site_id)))))`
	}
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.hostname, COALESCE(cl.id::text,''), COALESCE(cl.name,''), COALESCE(s.id::text,''), COALESCE(s.name,''),
		       COALESCE(g.id::text,''), COALESCE(g.name,''),
		       CASE WHEN `+automaticFeatureUpdateSQL+` THEN 'missing' ELSE ap.status END,
		       EXISTS (SELECT 1 FROM patch_approvals pa WHERE pa.patch_id=ap.patch_id AND pa.scope_type='agent'
		         AND lower(pa.scope_id)=a.id::text AND pa.decision='decline'),
		       `+decideClient+`, `+decideSite+`, `+decideGroup+`
		FROM agent_patches ap
		JOIN patches p ON p.id = ap.patch_id
		JOIN agents a ON a.id = ap.agent_id AND ap.patch_id = $`+itoa(len(args))+reportJoins+where+`
		ORDER BY a.hostname, a.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PatchDeviceRow{}
	for rows.Next() {
		var r PatchDeviceRow
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.ClientID, &r.Client, &r.SiteID, &r.Site, &r.GroupID, &r.Group,
			&r.Status, &r.Declined, &r.DecideClient, &r.DecideSite, &r.DecideGroup); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PatchCatalog lists distinct patches with per-state device counts, filtered to
// the caller's scope (reuses ReportFilter) and, unless approval is "", to the
// patches with at least one device in that approval state.
func (s *Store) PatchCatalog(ctx context.Context, f ReportFilter, approval string) ([]PatchCatalogRow, error) {
	if !ValidPatchApprovalFilter(approval) {
		return nil, fmt.Errorf("invalid approval filter %q", approval)
	}
	where, args := f.where()
	q := `
		SELECT p.id, p.os, p.identifier, p.title, p.classification, p.kb, p.cves,
		       p.reboot_required, p.first_seen, p.last_seen,
		       COUNT(*) FILTER (WHERE ap.status IN ('missing','approved','installing','failed')),
		       COUNT(*) FILTER (WHERE ap.status = 'approved'),
		       COUNT(*) FILTER (WHERE ap.status = 'missing'),
		       COUNT(*) FILTER (WHERE ap.status = 'installing'),
		       COUNT(*) FILTER (WHERE ap.status = 'failed'),
		       COUNT(*) FILTER (WHERE ap.status = 'installed'),
		       COUNT(*) FILTER (WHERE ap.status = 'excluded'),
		       COUNT(*) FILTER (WHERE ap.status <> 'missing' AND (
		         p.id NOT IN (SELECT patch_id FROM patch_approvals)
		         OR NOT EXISTS (SELECT 1 FROM patch_approvals pa WHERE pa.patch_id = ap.patch_id AND (
		           pa.scope_type = ''
		           OR (pa.scope_type = 'agent'  AND lower(pa.scope_id) = a.id::text)
		           OR (pa.scope_type = 'group'  AND lower(pa.scope_id) = a.group_id::text)
		           OR (pa.scope_type = 'site'   AND lower(pa.scope_id) = a.site_id::text)
		           OR (pa.scope_type = 'client' AND lower(pa.scope_id) = s.client_id::text)))))
		FROM patches p
		JOIN agent_patches ap ON ap.patch_id = p.id
		JOIN agents a ON a.id = ap.agent_id` + reportJoins + where + `
		GROUP BY p.id
		ORDER BY (p.classification='security') DESC, p.classification, p.title`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PatchCatalogRow
	for rows.Next() {
		var r PatchCatalogRow
		if err := rows.Scan(&r.ID, &r.OS, &r.Identifier, &r.Title, &r.Classification, &r.KB,
			&r.CVEs, &r.RebootRequired, &r.FirstSeen, &r.LastSeen, &r.MissingCount, &r.ApprovedCount,
			&r.PendingCount, &r.InstallingCount, &r.FailedCount, &r.InstalledCount, &r.DeclinedCount,
			&r.WithoutDecisionCount); err != nil {
			return nil, err
		}
		r.Approval = catalogApproval(r)
		r.OSVersion = r.InstallsOSVersion()
		if matchesApprovalFilter(r, approval) {
			out = append(out, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, s.addDecisionScopes(ctx, f.ScopeUserID, out)
}

// PatchDecision is a decision recorded for a patch.
type PatchDecision struct {
	ScopeType string `json:"scope_type"` // "" = every device
	ScopeID   string `json:"scope_id"`
	Name      string `json:"name"`
	Where     string `json:"where"` // the client and site the scope is in
	Decision  string `json:"decision"`
}

// visibleDecisionsSQL selects the recorded decisions a user may see ($1 is the
// user's id, or NULL for a caller without access scopes): the ones for every
// device, and the ones that cover a device the user sees. A decision whose
// client, site, department or device is gone covers nothing and is left out.
const visibleDecisionsSQL = `
	SELECT pa.patch_id, pa.scope_type, lower(pa.scope_id) AS scope_id,
	       COALESCE(dc.name, ds.name, dg.name, da.hostname, '') AS name,
	       concat_ws(' · ', pc.name, ps.name) AS place,
	       CASE pa.decision WHEN 'decline' THEN 'decline' ELSE 'approve' END AS decision
	FROM patch_approvals pa
	LEFT JOIN clients dc ON pa.scope_type = 'client' AND dc.id::text = lower(pa.scope_id)
	LEFT JOIN sites ds ON pa.scope_type = 'site' AND ds.id::text = lower(pa.scope_id)
	LEFT JOIN device_groups dg ON pa.scope_type = 'group' AND dg.id::text = lower(pa.scope_id)
	LEFT JOIN agents da ON pa.scope_type = 'agent' AND da.id::text = lower(pa.scope_id)
	LEFT JOIN sites ps ON ps.id = COALESCE(dg.site_id, da.site_id)
	LEFT JOIN clients pc ON pc.id = COALESCE(ds.client_id, ps.client_id)
	WHERE (pa.scope_type = '' OR COALESCE(dc.id, ds.id, dg.id, da.id) IS NOT NULL)
	  AND (pa.scope_type = '' OR $1::uuid IS NULL
	    OR NOT EXISTS (SELECT 1 FROM user_scopes WHERE user_id = $1::uuid)
	    OR EXISTS (
	      SELECT 1 FROM agents va
	      LEFT JOIN sites vs ON vs.id = va.site_id
	      JOIN user_scopes us ON us.user_id = $1::uuid AND (
	        (us.scope_type = 'agent' AND us.scope_id = va.id)
	        OR (us.scope_type = 'group' AND us.scope_id = va.group_id)
	        OR (us.scope_type = 'site' AND us.scope_id = va.site_id)
	        OR (us.scope_type = 'client' AND us.scope_id = vs.client_id))
	      WHERE va.id = da.id OR va.group_id = dg.id OR va.site_id = ds.id OR vs.client_id = dc.id))`

// nullableUserID is $1 of visibleDecisionsSQL.
func nullableUserID(userID string) *string {
	if userID == "" {
		return nil
	}
	return &userID
}

// PatchDecisions lists the decisions recorded for a patch that the user may see
// ("" for a caller without access scopes), widest first.
func (s *Store) PatchDecisions(ctx context.Context, userID, patchID string) ([]PatchDecision, error) {
	rows, err := s.pool.Query(ctx, `SELECT scope_type, scope_id, name, place, decision FROM (`+visibleDecisionsSQL+`) d
		WHERE patch_id = $2
		ORDER BY CASE scope_type WHEN '' THEN 0 WHEN 'client' THEN 1 WHEN 'site' THEN 2 WHEN 'group' THEN 3 ELSE 4 END, name, place, scope_id`,
		nullableUserID(userID), patchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PatchDecision{}
	for rows.Next() {
		var d PatchDecision
		if err := rows.Scan(&d.ScopeType, &d.ScopeID, &d.Name, &d.Where, &d.Decision); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// addDecisionScopes fills in what the catalog says about the recorded
// decisions of each row.
func (s *Store) addDecisionScopes(ctx context.Context, userID string, patches []PatchCatalogRow) error {
	if len(patches) == 0 {
		return nil
	}
	byID := make(map[string]*PatchCatalogRow, len(patches))
	ids := make([]string, len(patches))
	for i := range patches {
		ids[i] = patches[i].ID
		byID[ids[i]] = &patches[i]
	}
	rows, err := s.pool.Query(ctx, `SELECT patch_id::text, scope_type = '', decision, count(*), min(name), min(place)
		FROM (`+visibleDecisionsSQL+`) d
		WHERE patch_id = ANY($2::uuid[]) GROUP BY patch_id, scope_type = '', decision`, nullableUserID(userID), ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, decision string
			fleet        bool
			scope        PatchDecisionScope
		)
		if err := rows.Scan(&id, &fleet, &decision, &scope.Count, &scope.Name, &scope.Where); err != nil {
			return err
		}
		if scope.Count > 1 {
			scope.Name, scope.Where = "", ""
		}
		switch r := byID[id]; {
		case r == nil:
		case fleet:
			r.FleetDecision = decision
		case decision == "decline":
			r.DeclinedFor = scope
		default:
			r.ApprovedFor = scope
		}
	}
	return rows.Err()
}

// narrowerDecisionsClause selects the decisions for a patch ($1) recorded at a
// scope inside the given one: every scoped decision under the global scope, the
// sites, departments and devices of a client, the departments and devices of a
// site, the devices of a department ($2 is the scope's id). It also says whether
// $2 is used; a device has nothing narrower.
func narrowerDecisionsClause(scopeType string) (clause string, usesScopeID, ok bool) {
	switch scopeType {
	case "":
		return "scope_type <> ''", false, true
	case "client":
		return `((scope_type = 'site' AND lower(scope_id) IN (SELECT id::text FROM sites WHERE client_id = $2::uuid))
		  OR (scope_type = 'group' AND lower(scope_id) IN (SELECT g.id::text FROM device_groups g JOIN sites s ON s.id = g.site_id WHERE s.client_id = $2::uuid))
		  OR (scope_type = 'agent' AND lower(scope_id) IN (SELECT a.id::text FROM agents a JOIN sites s ON s.id = a.site_id WHERE s.client_id = $2::uuid)))`, true, true
	case "site":
		return `((scope_type = 'group' AND lower(scope_id) IN (SELECT id::text FROM device_groups WHERE site_id = $2::uuid))
		  OR (scope_type = 'agent' AND lower(scope_id) IN (SELECT id::text FROM agents WHERE site_id = $2::uuid)))`, true, true
	case "group":
		return `(scope_type = 'agent' AND lower(scope_id) IN (SELECT id::text FROM agents WHERE group_id = $2::uuid))`, true, true
	default:
		return "", false, false
	}
}

// SetApproval records an approve/decline for a patch within a scope and moves the
// matching agent_patches rows to approved/excluded, failed ones included so that
// approving again retries them (never touching in-flight or installed rows). It
// returns how many devices changed state.
//
// The newest decision governs its whole scope: narrower decisions inside it are
// replaced, the same way its rows are. Devices that report the patch later take
// the most specific decision left (see decisionStatusSQL), so without this a
// fleet-wide approval would show approved now and flip back to a site's older
// decline on that site's next scan.
func (s *Store) SetApproval(ctx context.Context, patchID, scopeType, scopeID, decision, source, actor string) (int, error) {
	return s.SetApprovalExcept(ctx, patchID, scopeType, scopeID, decision, source, actor, nil)
}

// ErrPatchExceptionScope means a device left out of an approval is not inside
// the scope the approval is for.
var ErrPatchExceptionScope = errors.New("a device left out must be inside the scope of the approval")

// SetApprovalExcept is SetApproval for a scope without some of its devices: the
// patch is declined on those in the same transaction, so none of them is ever
// seen as approved. The count leaves them out.
func (s *Store) SetApprovalExcept(ctx context.Context, patchID, scopeType, scopeID, decision, source, actor string, except []string) (int, error) {
	switch scopeType {
	case "", "client", "site", "group", "agent":
	default:
		// agentScopeClause reads anything else as the whole fleet.
		return 0, fmt.Errorf("invalid scope_type %q", scopeType)
	}
	if scopeType != "" {
		// Stored as text: keep the canonical form decisionStatusSQL compares.
		u, err := uuid.Parse(scopeID)
		if err != nil {
			return 0, fmt.Errorf("invalid scope_id: %w", err)
		}
		scopeID = u.String()
	}
	left := make([]string, 0, len(except))
	for _, id := range except {
		u, err := uuid.Parse(id)
		if err != nil {
			return 0, fmt.Errorf("invalid device left out: %w", err)
		}
		if !slices.Contains(left, u.String()) {
			left = append(left, u.String())
		}
	}
	if len(left) > 0 && (decision != "approve" || scopeType == "agent") {
		return 0, fmt.Errorf("only an approval for more than one device can leave devices out")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	// Before the decision is recorded: it would make an automatic approval look
	// like a person's, and the device would be left out of the count.
	if _, err := tx.Exec(ctx, `UPDATE agent_patches ap SET status='missing'
		FROM patches p WHERE p.id=ap.patch_id AND ap.patch_id=$1 AND `+automaticFeatureUpdateSQL, patchID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO patch_approvals (id, patch_id, scope_type, scope_id, decision, source, actor)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (patch_id, scope_type, scope_id) DO UPDATE SET
		    decision=EXCLUDED.decision, source=EXCLUDED.source, actor=EXCLUDED.actor, created_at=now()`,
		newID(), patchID, scopeType, scopeID, decision, source, actor); err != nil {
		return 0, err
	}
	if clause, usesScopeID, ok := narrowerDecisionsClause(scopeType); ok {
		args := []any{patchID}
		if usesScopeID {
			args = append(args, scopeID)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM patch_approvals WHERE patch_id = $1 AND `+clause, args...); err != nil {
			return 0, err
		}
	}
	// After the narrower decisions are gone, so these ones stay.
	if len(left) > 0 {
		ids := make([]string, len(left))
		for i := range ids {
			ids[i] = newID()
		}
		clause, sargs := agentScopeClause(scopeType, scopeID, 5)
		tag, err := tx.Exec(ctx, `
			INSERT INTO patch_approvals (id, patch_id, scope_type, scope_id, decision, source, actor)
			SELECT d.id, $1::uuid, 'agent', d.agent_id::text, 'decline', 'manual', $4::text
			FROM unnest($2::uuid[], $3::uuid[]) AS d(id, agent_id)
			WHERE EXISTS (SELECT 1 FROM agents a WHERE a.id = d.agent_id) AND `+clause,
			append([]any{patchID, ids, left, actor}, sargs...)...)
		if err != nil {
			return 0, err
		}
		if int(tag.RowsAffected()) != len(left) {
			return 0, ErrPatchExceptionScope
		}
		if _, err := tx.Exec(ctx, `UPDATE agent_patches SET status=$3, error=''
			WHERE patch_id=$1 AND agent_id = ANY($2::uuid[]) AND status IN ('missing','approved','failed')`,
			patchID, left, models.PatchStatusExcluded); err != nil {
			return 0, err
		}
	}
	newStatus := models.PatchStatusApproved
	if decision == "decline" {
		newStatus = models.PatchStatusExcluded
	}
	clause, sargs := agentScopeClause(scopeType, scopeID, 3)
	args := append([]any{patchID, left}, sargs...)
	tag, err := tx.Exec(ctx, `UPDATE agent_patches SET status=$`+itoa(len(args)+1)+`, error=''
		WHERE patch_id=$1 AND agent_id <> ALL($2::uuid[]) AND status IN ('missing','approved','excluded','failed')
		AND status <> $`+itoa(len(args)+1)+` AND `+clause,
		append(args, newStatus)...)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), tx.Commit(ctx)
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

// ApprovedIdentifiers returns the patch identifiers currently approved for a
// device (ready to install).
func (s *Store) ApprovedIdentifiers(ctx context.Context, agentID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT p.identifier FROM agent_patches ap
		JOIN patches p ON p.id=ap.patch_id WHERE ap.agent_id=$1 AND ap.status='approved'
		AND `+installableSQL, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ClaimApprovedPatches reserves exactly the approved identifiers and registers
// the install requests for reboot tracking in the same statement. Windows
// feature updates come in a request of their own, and only those a person
// approved: one approved automatically stays where it is, and so does a patch
// declined for the device. Never send a request with an empty list.
func (s *Store) ClaimApprovedPatches(ctx context.Context, agentID string, identifiers []string) (patches, featureUpdates protocol.PatchInstallMsg, err error) {
	patches.RequestID = newID()
	featureUpdates.RequestID, featureUpdates.FeatureUpdates = newID(), true
	rows, err := s.pool.Query(ctx, `WITH claimed AS (
		UPDATE agent_patches ap SET status='installing', error='', install_claimed_at=now(),
			install_request_id=CASE WHEN p.classification='`+models.PatchClassUpgrade+`' THEN $4 ELSE $3 END
		FROM patches p WHERE p.id=ap.patch_id AND ap.agent_id=$1 AND ap.status='approved'
		AND EXISTS (SELECT 1 FROM agents WHERE id=$1 AND revoked_at IS NULL)
		AND ($2::text[] IS NULL OR p.identifier = ANY($2))
		AND `+installableSQL+`
		RETURNING ap.agent_id, p.identifier, ap.install_request_id
	), registered AS (
		INSERT INTO agent_reboot_patch_results (agent_id, request_id, dispatched_at)
		SELECT DISTINCT agent_id, install_request_id, now() FROM claimed
	) SELECT identifier, install_request_id FROM claimed`,
		agentID, nilIfEmpty(identifiers), patches.RequestID, featureUpdates.RequestID)
	if err != nil {
		return protocol.PatchInstallMsg{}, protocol.PatchInstallMsg{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var identifier, requestID string
		if err := rows.Scan(&identifier, &requestID); err != nil {
			return protocol.PatchInstallMsg{}, protocol.PatchInstallMsg{}, err
		}
		if requestID == featureUpdates.RequestID {
			featureUpdates.Identifiers = append(featureUpdates.Identifiers, identifier)
		} else {
			patches.Identifiers = append(patches.Identifiers, identifier)
		}
	}
	return patches, featureUpdates, rows.Err()
}

// ResetAutomaticFeatureUpdateApprovals returns to missing the feature updates a
// patch policy approved, on any device, before they had a classification of
// their own (they were "other"). Nothing installs them, so left approved they
// would only look ready to install. Approvals a person recorded are kept.
func (s *Store) ResetAutomaticFeatureUpdateApprovals(ctx context.Context) (int, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_patches ap SET status='missing'
		FROM patches p WHERE p.id=ap.patch_id AND `+automaticFeatureUpdateSQL)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RequeueClaimedPatches releases only this undelivered attempt. A concurrent
// scan can change the status, and a later dispatch can replace the claim.
func (s *Store) RequeueClaimedPatches(ctx context.Context, agentID, requestID string) error {
	_, err := s.pool.Exec(ctx, `WITH cancelled AS (
		DELETE FROM agent_reboot_patch_results
		WHERE agent_id=$1 AND request_id=$2 AND recorded_at IS NULL RETURNING request_id
	) UPDATE agent_patches SET install_claimed_at=NULL, install_request_id=NULL,
		status=CASE WHEN status='installing' THEN 'approved' ELSE status END
		WHERE agent_id=$1 AND install_request_id IN (SELECT request_id FROM cancelled)`, agentID, requestID)
	return err
}

func nilIfEmpty(s []string) any {
	if len(s) == 0 {
		return nil
	}
	return s
}

func cleanPatchText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

func validPatchRequestID(id string) bool {
	return id != "" && len(id) <= 128 && utf8.ValidString(id) && !strings.ContainsRune(id, 0)
}

// RecordPatchInstallRequest registers a server-dispatched install request ID so
// only genuine server dispatches can trigger a patch-derived reboot generation.
func (s *Store) RecordPatchInstallRequest(ctx context.Context, agentID, requestID string) error {
	if !validPatchRequestID(requestID) {
		return errors.New("invalid patch install request id")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO agent_reboot_patch_results (agent_id, request_id, dispatched_at)
		SELECT id, $2, now() FROM agents WHERE id=$1 AND revoked_at IS NULL
		ON CONFLICT DO NOTHING`, agentID, requestID)
	return err
}

// Windows may return more than one update for a KB. Keep the first failure
// and combine restart requirements only among successful results.
func patchOutcomes(results []protocol.PatchResultItem) []protocol.PatchResultItem {
	var out []protocol.PatchResultItem
	seen := make(map[string]int, len(results))
	for _, r := range results {
		if r.Identifier == "" || cleanPatchText(r.Identifier) != r.Identifier {
			continue
		}
		if r.Success {
			r.Error = ""
		} else {
			r.Error = cleanPatchText(r.Error)
			r.RebootRequired = false
		}
		if i, ok := seen[r.Identifier]; ok {
			if out[i].Success {
				r.RebootRequired = r.Success && (out[i].RebootRequired || r.RebootRequired)
				out[i] = r
			}
			continue
		}
		seen[r.Identifier] = len(out)
		out = append(out, r)
	}
	return out
}

// ApplyPatchResult updates agent_patches from an install run and flags a pending
// reboot when needed.
func (s *Store) ApplyPatchResult(ctx context.Context, agentID string, res *protocol.PatchResultMsg) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Consume the dispatch before processing any item. A replay must not
	// take the place of a later attempt, even if it names the same patch.
	if res.RequestID != "" {
		if !validPatchRequestID(res.RequestID) {
			return nil
		}
		tag, err := tx.Exec(ctx, `UPDATE agent_reboot_patch_results SET recorded_at=clock_timestamp()
			WHERE agent_id=$1 AND request_id=$2 AND recorded_at IS NULL
			  AND EXISTS (SELECT 1 FROM agents WHERE id=$1 AND revoked_at IS NULL)`, agentID, res.RequestID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
	}
	for _, r := range patchOutcomes(res.Results) {
		status, kind := models.PatchStatusInstalled, "patch_installed"
		if !r.Success {
			status, kind = models.PatchStatusFailed, "patch_failed"
		}
		// A scan can change 'installing' before the reply. Use the outstanding
		// claim, including for older agents that do not echo the request ID.
		// Only rows updated here produce events, with the same outcome.
		if _, err := tx.Exec(ctx, `WITH applied AS (
			UPDATE agent_patches ap SET status=$3, installed_at=CASE WHEN $3='installed' THEN now() END,
				error=$4, install_result_at=now(), install_request_id=NULL
			FROM patches p WHERE p.id=ap.patch_id AND ap.agent_id=$1 AND p.identifier=$2
			  AND ap.install_claimed_at IS NOT NULL
			  AND (ap.install_result_at IS NULL OR ap.install_result_at < ap.install_claimed_at)
			  AND ($5::text='' OR ap.install_request_id=$5)
			RETURNING ap.agent_id, p.identifier, p.title, p.kb, p.classification
		) INSERT INTO device_events (agent_id, kind, title, detail)
			SELECT agent_id, $6::text, left(COALESCE(NULLIF(title, ''), identifier), 500),
				jsonb_build_object('identifier', left(identifier, 500), 'kb', left(kb, 500), 'classification', classification,
					'error', $7::text, 'reboot_required', $8::boolean)
			FROM applied`, agentID, r.Identifier, status, r.Error, res.RequestID, kind, truncateEventText(r.Error), r.RebootRequired); err != nil {
			return err
		}
	}
	switch {
	case res.RequestID != "" && res.RebootRequired:
		if _, err := tx.Exec(ctx, `UPDATE agents SET reboot_pending=TRUE, reboot_patch_required=TRUE,
			reboot_patch_required_at=clock_timestamp(),
			reboot_pending_since=COALESCE(reboot_pending_since, now())
			WHERE id=$1 AND revoked_at IS NULL`, agentID); err != nil {
			return err
		}
	case res.RequestID == "" && res.RebootRequired:
		// Legacy results without a request ID share one bounded lifetime slot
		// per agent so replays cannot reopen eligibility or grow storage.
		if _, err := tx.Exec(ctx, `WITH first_result AS (
			INSERT INTO agent_reboot_patch_results(agent_id, request_id, recorded_at)
			SELECT id, '', clock_timestamp() FROM agents WHERE id=$1 AND revoked_at IS NULL
			ON CONFLICT DO NOTHING RETURNING agent_id
		) UPDATE agents SET reboot_pending=TRUE, reboot_patch_required=TRUE,
			reboot_patch_required_at=clock_timestamp(),
			reboot_pending_since=COALESCE(reboot_pending_since, now())
			WHERE id IN (SELECT agent_id FROM first_result)`, agentID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SetRebootPending toggles a legacy flag; dispatch must never clear it.
func (s *Store) SetRebootPending(ctx context.Context, agentID string, v bool) error {
	// reboot_pending_since dates the start of a pending reboot, for the
	// reboot_pending rule's delay: kept while it stays pending, cleared after.
	_, err := s.pool.Exec(ctx, `UPDATE agents SET reboot_pending=$2,
		reboot_pending_since=CASE WHEN $2 THEN COALESCE(reboot_pending_since, now()) END WHERE id=$1`, agentID, v)
	return err
}

// PatchScanDue returns agent ids that have never scanned or scanned longer ago
// than interval (the scheduler filters these to online agents).
func (s *Store) PatchScanDue(ctx context.Context, interval time.Duration) ([]string, error) {
	if err := s.ExpirePatchScans(ctx); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT a.id FROM agents a LEFT JOIN agent_patch_scan_state ps ON ps.agent_id=a.id
 WHERE (ps.status IS NULL OR ps.status<>'pending') AND
 (ps.last_attempt IS NULL OR ps.last_attempt < now()- CASE WHEN ps.consecutive_failures>0
 THEN make_interval(secs => LEAST(21600,900*power(2,LEAST(ps.consecutive_failures-1,5)))::double precision)
 ELSE $1::interval END)`, interval.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIDs(rows)
}

// RebootPendingAgents returns agent ids flagged as needing a reboot.
func (s *Store) RebootPendingAgents(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM agents WHERE reboot_pending`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIDs(rows)
}

func scanIDs(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]string, error) {
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func scanStrings(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]string, error) {
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return nil, err
		}
		out = append(out, value)
	}
	return out, rows.Err()
}

// ===================== Patch policies =====================

const patchPolicyCols = `id, name, enabled, auto_approve, auto_approve_age_days, exclusions,
	window_days, window_start_min, window_end_min, timezone, reboot, proposed_by, approved_by, created_at`

func scanPatchPolicy(row interface{ Scan(...any) error }) (*models.PatchPolicy, error) {
	var p models.PatchPolicy
	if err := row.Scan(&p.ID, &p.Name, &p.Enabled, &p.AutoApprove, &p.AutoApproveAgeDays,
		&p.Exclusions, &p.WindowDays, &p.WindowStartMin, &p.WindowEndMin, &p.Timezone, &p.Reboot,
		&p.ProposedBy, &p.ApprovedBy, &p.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.Pending = p.ProposedBy != "" && p.ApprovedBy == ""
	return &p, nil
}

// GetPatchPolicy fetches one patch policy.
func (s *Store) GetPatchPolicy(ctx context.Context, id string) (*models.PatchPolicy, error) {
	return scanPatchPolicy(s.pool.QueryRow(ctx, `SELECT `+patchPolicyCols+` FROM patch_policies WHERE id=$1`, id))
}

func (s *Store) CreatePatchPolicy(ctx context.Context, p *models.PatchPolicy) (*models.PatchPolicy, error) {
	return p, insertPatchPolicy(ctx, s.pool, p)
}

// insertPatchPolicy writes a new patch policy through pool or transaction q.
// An AI proposal (ProposedBy set) is always written switched off.
func insertPatchPolicy(ctx context.Context, q dbQuerier, p *models.PatchPolicy) error {
	p.ID = newID()
	if p.ProposedBy != "" {
		p.Enabled, p.ApprovedBy = false, ""
	}
	p.Reboot = defReboot(p.Reboot)
	p.Pending = p.ProposedBy != ""
	return q.QueryRow(ctx, `INSERT INTO patch_policies
		(id,name,enabled,auto_approve,auto_approve_age_days,exclusions,window_days,window_start_min,window_end_min,reboot,timezone,proposed_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,COALESCE(NULLIF($11,''),'UTC'),$12) RETURNING timezone, created_at`,
		p.ID, p.Name, p.Enabled, emptyToArr(p.AutoApprove), p.AutoApproveAgeDays, emptyToArr(p.Exclusions),
		emptyToIntArr(p.WindowDays), p.WindowStartMin, p.WindowEndMin, p.Reboot, p.Timezone, p.ProposedBy).Scan(&p.Timezone, &p.CreatedAt)
}

func defReboot(r string) string {
	switch r {
	case models.RebootNever, models.RebootIfRequired, models.RebootAlways:
		return r
	default:
		return models.RebootIfRequired
	}
}

// UpdatePatchPolicy replaces a policy's settings. An empty Timezone keeps the
// zone it had, so a client that does not know about zones cannot move its
// window; p.Timezone comes back as the zone in effect.
func (s *Store) UpdatePatchPolicy(ctx context.Context, p *models.PatchPolicy) error {
	err := s.pool.QueryRow(ctx, `UPDATE patch_policies SET name=$2, enabled=$3, auto_approve=$4,
		auto_approve_age_days=$5, exclusions=$6, window_days=$7, window_start_min=$8,
		window_end_min=$9, reboot=$10, timezone=COALESCE(NULLIF($11,''), timezone) WHERE id=$1
		RETURNING timezone`,
		p.ID, p.Name, p.Enabled, emptyToArr(p.AutoApprove), p.AutoApproveAgeDays, emptyToArr(p.Exclusions),
		emptyToIntArr(p.WindowDays), p.WindowStartMin, p.WindowEndMin, defReboot(p.Reboot), p.Timezone).Scan(&p.Timezone)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *Store) DeletePatchPolicy(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM patch_policies WHERE id=$1`, id)
	return err
}

func (s *Store) ListPatchPolicies(ctx context.Context) ([]models.PatchPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+patchPolicyCols+` FROM patch_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.PatchPolicy
	for rows.Next() {
		p, err := scanPatchPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *Store) PatchPolicyExists(ctx context.Context, policyID string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM patch_policies WHERE id=$1)`, policyID).Scan(&ok)
	return ok, err
}

// PatchPolicyAllowedForUser reports whether at least one assignment intersects
// the user's visible devices. It is intended for reads, not mutations.
func (s *Store) PatchPolicyAllowedForUser(ctx context.Context, userID, policyID string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM patch_policy_assignments pa
		JOIN agents a ON (
		  (pa.scope_type='global')
		  OR (pa.scope_type='agent' AND pa.scope_id=a.id)
		  OR (pa.scope_type='site' AND pa.scope_id=a.site_id)
		  OR (pa.scope_type='client' AND pa.scope_id=(SELECT si.client_id FROM sites si WHERE si.id=a.site_id)))
		WHERE pa.policy_id=$2 AND (
		  NOT EXISTS (SELECT 1 FROM user_scopes WHERE user_id=$1)
		  OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id=$1 AND (
		    (us.scope_type='agent' AND us.scope_id=a.id)
		    OR (us.scope_type='group' AND us.scope_id=a.group_id)
		    OR (us.scope_type='site' AND us.scope_id=a.site_id)
		    OR (us.scope_type='client' AND us.scope_id=(SELECT si.client_id FROM sites si WHERE si.id=a.site_id)))))
		)`, userID, policyID).Scan(&ok)
	return ok, err
}

// PatchPolicyManageAllowedForUser requires every assignment to be wholly
// controlled by the user. Unassigned global policies are not scoped resources.
func (s *Store) PatchPolicyManageAllowedForUser(ctx context.Context, userID, policyID string) (bool, error) {
	assignments, err := s.ListPatchPolicyAssignments(ctx, policyID)
	if err != nil {
		return false, err
	}
	if len(assignments) == 0 {
		return false, nil
	}
	for _, a := range assignments {
		ok, err := s.ScopeAllowedForUser(ctx, userID, a.ScopeType, a.ScopeID)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func (s *Store) ListPatchPolicyAssignments(ctx context.Context, policyID string) ([]models.PatchPolicyAssignment, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+assignmentCols+`
		FROM patch_policy_assignments WHERE policy_id=$1 ORDER BY created_at, id`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.PatchPolicyAssignment
	for rows.Next() {
		var a models.PatchPolicyAssignment
		if err := rows.Scan(&a.ID, &a.PolicyID, &a.ScopeType, &a.ScopeID, &a.OS, &a.Role, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetPatchPolicyAssignment(ctx context.Context, id string) (*models.PatchPolicyAssignment, error) {
	var a models.PatchPolicyAssignment
	err := s.pool.QueryRow(ctx, `SELECT `+assignmentCols+`
		FROM patch_policy_assignments WHERE id=$1`, id).
		Scan(&a.ID, &a.PolicyID, &a.ScopeType, &a.ScopeID, &a.OS, &a.Role, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// AddPatchPolicyAssignment binds a patch policy to a scope; the optional
// (os, role) narrow it to the matching devices.
func (s *Store) AddPatchPolicyAssignment(ctx context.Context, policyID, scopeType, scopeID string, filters ...string) error {
	os, role := targetFilters(filters)
	if err := validateAssignmentTarget(scopeType, scopeID, os, role); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO patch_policy_assignments (id,policy_id,scope_type,scope_id,os,role)
		VALUES ($1,$2,$3,$4,$5,$6)`, newID(), policyID, scopeType, scopeID, os, role)
	return err
}

func (s *Store) DeletePatchPolicyAssignment(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM patch_policy_assignments WHERE id=$1`, id)
	return err
}

// PatchPoliciesForAgent resolves the switched-on patch policies that reach an
// agent: an assignment's scope covers it and its OS and role match, and the
// policy does not exclude it (patchPolicyReachesSQL).
func (s *Store) PatchPoliciesForAgent(ctx context.Context, agentID string) ([]models.PatchPolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+patchPolicyCols+` FROM patch_policies pp
		WHERE pp.enabled AND EXISTS (SELECT 1 FROM agents dev WHERE dev.id = $1 AND `+patchPolicyReachesSQL("pp", "dev")+`)
		ORDER BY pp.name`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.PatchPolicy
	for rows.Next() {
		p, err := scanPatchPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// AutoApproveForAgent approves an agent's eligible missing patches per a policy:
// classification in auto_approve, old enough (first_seen <= now-age), not excluded
// or manually-declined. Returns how many it approved. A feature update is never
// approved here, even by a policy saved with "upgrade" before validation refused
// it: a new Windows version installs only on a person's approval.
func (s *Store) AutoApproveForAgent(ctx context.Context, agentID string, p *models.PatchPolicy) (int, error) {
	if len(p.AutoApprove) == 0 {
		return 0, nil
	}
	cutoff := time.Now().AddDate(0, 0, -p.AutoApproveAgeDays)
	tag, err := s.pool.Exec(ctx, `UPDATE agent_patches ap SET status='approved'
		FROM patches pt WHERE pt.id=ap.patch_id AND ap.agent_id=$1 AND ap.status='missing'
		AND pt.classification = ANY($2) AND pt.first_seen <= $3
		AND pt.classification <> '`+models.PatchClassUpgrade+`'
		AND pt.classification <> ALL($4) AND pt.identifier <> ALL($4)
		AND NOT `+declinedSQL,
		agentID, p.AutoApprove, cutoff, emptyToArr(p.Exclusions))
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func emptyToArr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func emptyToIntArr(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

// ===================== Compliance =====================

// ComplianceReport summarizes patch state per in-scope device.
func (s *Store) ComplianceReport(ctx context.Context, f ReportFilter) ([]models.ComplianceRow, error) {
	if err := s.ExpirePatchScans(ctx); err != nil {
		return nil, err
	}
	where, args := f.where()
	q := `
		SELECT a.id, a.hostname, a.description, a.os, COALESCE(cl.id::text,''), COALESCE(s.id::text,''), COALESCE(g.id::text,''), COALESCE(cl.name,''), COALESCE(s.name,''), COALESCE(g.name,''),
		       COUNT(ap.patch_id) FILTER (WHERE ap.status IN ('missing','approved','installing')),
		       COUNT(ap.patch_id) FILTER (WHERE ap.status IN ('missing','approved','installing') AND pt.classification IN ('security','critical')),
		       COUNT(ap.patch_id) FILTER (WHERE ap.status='approved'),
		       COUNT(ap.patch_id) FILTER (WHERE ap.status='failed'),
		       a.status, a.reboot_pending, a.last_patch_scan, a.reboot_status, a.reboot_reason, a.reboot_checked_at,
		       (a.status = 'online' AND a.reboot_checked_at IS NOT NULL AND a.reboot_checked_at > now() - interval '2 minutes'),
		       a.reboot_pending_since, a.reboot_requested_at, a.reboot_observed_at, to_jsonb(ps), now()
		FROM agents a` + reportJoins + `
		LEFT JOIN agent_patch_scan_state ps ON ps.agent_id=a.id
		LEFT JOIN agent_patches ap ON ap.agent_id = a.id
		LEFT JOIN patches pt ON pt.id = ap.patch_id` + where + `
		GROUP BY a.id, cl.id, s.id, g.id, cl.name, s.name, g.name, ps.agent_id
		ORDER BY a.hostname`
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.ComplianceRow
	for rows.Next() {
		var r models.ComplianceRow
		var rebootFresh bool
		var stateJSON []byte
		var dbNow time.Time
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.Description, &r.OS, &r.ClientID, &r.SiteID, &r.GroupID, &r.Client, &r.Site, &r.Department,
			&r.MissingTotal, &r.MissingSec, &r.Approved, &r.Failed, &r.AgentStatus, &r.RebootPending, &r.LastScan,
			&r.RebootStatus, &r.RebootReason, &r.RebootCheckedAt, &rebootFresh, &r.RebootPendingSince, &r.RebootRequestedAt, &r.RebootObservedAt, &stateJSON, &dbNow); err != nil {
			return nil, err
		}
		r.RebootObservationFresh = &rebootFresh
		if len(stateJSON) > 0 {
			if err := json.Unmarshal(stateJSON, &r.ScanState); err != nil {
				return nil, err
			}
			r.ScanState.Freshness = models.PatchFreshness(r.ScanState, dbNow)
		}
		r.Status = complianceStatus(r)
		out = append(out, r)
	}
	return out, rows.Err()
}

func complianceStatus(r models.ComplianceRow) string {
	switch {
	case r.LastScan == nil:
		return "unknown"
	case r.MissingSec > 0 || r.Failed > 0:
		return "critical"
	case r.MissingTotal > 0 || r.RebootPending:
		return "at_risk"
	default:
		return "compliant"
	}
}
