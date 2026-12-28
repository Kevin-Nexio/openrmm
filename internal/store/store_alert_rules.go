package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/p1ngu/rmm/internal/models"
)

// ===================== Alert rules (docs/24-alert-rules.md) =====================

// AlertRuleDefaults returns the fleet default of every server rule type.
func (s *Store) AlertRuleDefaults(ctx context.Context) (map[string]models.AlertRuleDefault, error) {
	rows, err := s.pool.Query(ctx, `SELECT type, config, updated_by FROM alert_rule_defaults`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]models.AlertRuleDefault{}
	for rows.Next() {
		var d models.AlertRuleDefault
		var raw json.RawMessage
		if err := rows.Scan(&d.Type, &raw, &d.UpdatedBy); err != nil {
			return nil, err
		}
		cfg, err := models.ParseServerRuleConfig(d.Type, raw)
		if err != nil {
			return nil, fmt.Errorf("fleet default %s: %w", d.Type, err)
		}
		d.Config = cfg
		out[d.Type] = d
	}
	return out, rows.Err()
}

// SetAlertRuleDefault replaces one type's fleet default. The caller validates
// the config (models.ParseServerRuleConfig).
func (s *Store) SetAlertRuleDefault(ctx context.Context, ruleType string, cfg models.ServerRuleConfig, actor string) error {
	if cfg.OverrideParent {
		return fmt.Errorf("fleet defaults cannot override a parent rule")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE alert_rule_defaults SET config=$2, updated_by=$3, updated_at=now() WHERE type=$1`,
		ruleType, cfg.Raw(), actor)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// governingCandidates joins each device to every server rule of type $1 that
// can govern it: one it owns, and one of each switched-on policy whose
// assignment reaches it (scope, OS and role filters) and that does not
// exclude it. Only enabled rules count, and an AI proposal only once a person
// accepted it, so an unreviewed proposal cannot silence anything.
var governingCandidates = `
	FROM agents a
	JOIN LATERAL (
	  SELECT c.id AS check_id, NULL::uuid AS policy_id, 'device' AS scope, 5 AS rank, false AS filtered
	  FROM checks c JOIN check_attachments da ON da.check_id = c.id AND da.agent_id = a.id
	  WHERE c.type = $1
	  UNION ALL
	  SELECT c.id, pa.policy_id, pa.scope_type,
	         CASE pa.scope_type WHEN 'global' THEN 0 WHEN 'client' THEN 1 WHEN 'site' THEN 2 WHEN 'group' THEN 3 ELSE 4 END,
	         (pa.os <> '' OR pa.role <> '')
	  FROM policy_assignments pa
	  JOIN check_attachments pca ON pca.policy_id = pa.policy_id
	  JOIN checks c ON c.id = pca.check_id AND c.type = $1
	  WHERE pa.policy_id IN ` + activePoliciesSQL + ` AND ` + assignmentReachesSQL("pa", "a") + `
	    AND NOT ` + policyExcludesSQL(false, "pa.policy_id", "a") + `
	) src ON true
	JOIN checks c ON c.id = src.check_id
	LEFT JOIN policies p ON p.id = src.policy_id
	WHERE a.status <> 'revoked' AND c.enabled AND (c.proposed_by = '' OR c.approved_by <> '')`

// governingOrder is the precedence, applied with DISTINCT ON (a.id): the
// explicit Site replacements win over explicit Client replacements; otherwise the
// broadest scope decides (a policy assigned to every device, then to the
// client, the site, the department, the device, then a rule the device owns),
// so a client's rule holds for every device under it. At the same level an
// assignment narrowed by OS or role outranks one that is not, since it was
// aimed at this kind of device. Then the more sensitive rule
// wins (alert over ignore, a shorter delay, a smaller version gap, every job
// over tasks only, a higher severity), then the lower id, so the result never
// depends on row order.
const governingOrder = `
	ORDER BY a.id,
      CASE WHEN c.config->>'override_parent' = 'true' AND src.scope = 'site' THEN -2
           WHEN c.config->>'override_parent' = 'true' AND src.scope = 'client' THEN -1
           ELSE src.rank END,
      NOT src.filtered,
	  (c.config->>'mode' = 'ignore'),
	  COALESCE(NULLIF(c.config->>'after_min', '')::int, 0),
	  COALESCE(NULLIF(c.config->>'after_days', '')::int, 0),
	  CASE c.config->>'behind' WHEN 'patch' THEN 1 WHEN 'minor' THEN 2 ELSE 3 END,
	  (c.config->>'scope' = 'tasks'),
	  CASE c.config->>'severity' WHEN 'error' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END,
	  c.id`

// GoverningRules returns, per device id, the server rule of ruleType in force
// for it. Devices no rule governs are absent: the fleet default applies to them.
func (s *Store) GoverningRules(ctx context.Context, ruleType string) (map[string]models.GoverningRule, error) {
	return s.governingRules(ctx, ruleType, "")
}

// GoverningRuleForAgent uses the same resolver, bounded to one authorized device.
func (s *Store) GoverningRuleForAgent(ctx context.Context, ruleType, agentID string) (models.GoverningRule, error) {
	rules, err := s.governingRules(ctx, ruleType, agentID)
	return rules[agentID], err
}

func (s *Store) governingRules(ctx context.Context, ruleType, agentID string) (map[string]models.GoverningRule, error) {
	if !models.IsServerRule(ruleType) {
		return nil, fmt.Errorf("%q is not a server rule type", ruleType)
	}
	candidates := governingCandidates
	args := []any{ruleType}
	if agentID != "" {
		candidates += " AND a.id = $2"
		args = append(args, agentID)
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (a.id) a.id, c.id, c.name, c.config,
		COALESCE(p.id::text, ''), COALESCE(p.name, ''), src.scope, a.monitoring_scope_since`+candidates+governingOrder, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]models.GoverningRule{}
	for rows.Next() {
		var agentID string
		var raw json.RawMessage
		r := models.GoverningRule{Type: ruleType}
		if err := rows.Scan(&agentID, &r.CheckID, &r.Name, &raw, &r.PolicyID, &r.PolicyName, &r.ScopeType, &r.MonitoringScopeSince); err != nil {
			return nil, err
		}
		cfg, err := models.ParseServerRuleConfig(ruleType, raw)
		if err != nil {
			// A rule the console could not have saved: skip it, so one bad row
			// cannot take a whole fleet off its default.
			continue
		}
		r.Config = cfg
		out[agentID] = r
	}
	return out, rows.Err()
}

// CheckCoveredAgents lists the devices a check applies to through any of its
// attachments: the devices it is attached to, and every device a policy it is
// attached to reaches.
func (s *Store) CheckCoveredAgents(ctx context.Context, checkID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id FROM checks c JOIN agents a ON `+checkReachesSQL("c", "a")+`
		WHERE c.id = $1 AND a.status <> 'revoked'`, checkID)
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

// FailedPatch is one update that failed to install on a device and is still
// failed: what the patch_failure rule's alert names.
type FailedPatch struct {
	PatchID    string
	Identifier string
	Title      string
	KB         string
	Error      string
}

// FailedPatches returns, per device, the updates that failed to install and
// are still failed, by title.
func (s *Store) FailedPatches(ctx context.Context) (map[string][]FailedPatch, error) {
	// Only the start of each text is read: the alert shows a few hundred
	// bytes of it, and a device chose how long it is.
	rows, err := s.pool.Query(ctx, `SELECT ap.agent_id, p.id, left(p.identifier, 512), left(p.title, 512), left(p.kb, 512), left(ap.error, 2048)
 FROM agent_patches ap JOIN patches p ON p.id = ap.patch_id
 WHERE ap.status = 'failed'
 ORDER BY ap.agent_id, lower(COALESCE(NULLIF(p.title, ''), p.identifier)), p.identifier`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]FailedPatch{}
	for rows.Next() {
		var id string
		var f FailedPatch
		if err := rows.Scan(&id, &f.PatchID, &f.Identifier, &f.Title, &f.KB, &f.Error); err != nil {
			return nil, err
		}
		out[id] = append(out[id], f)
	}
	return out, rows.Err()
}

// RebootPendingSince returns, per device with a reboot pending, since when.
func (s *Store) RebootPendingSince(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, COALESCE(reboot_pending_since, now()) FROM agents WHERE reboot_pending AND status <> 'revoked'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// JobOutcome is the latest finished run of one scheduled task or script on one
// device.
type JobOutcome struct {
	MonitoringScopeSince time.Time
	AgentID              string
	Key                  string // task:<id> | script:<id> | adhoc
	FromTask             bool
	Failed               bool
	JobID                string
	Description          string
	At                   time.Time
}

// LatestJobOutcomes returns, per device and per scheduled task or script, the
// latest job that finished since `since`. Only the latest counts: a task that
// failed and then succeeded is healthy again.
func (s *Store) LatestJobOutcomes(ctx context.Context, since time.Time) ([]JobOutcome, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (j.agent_id, k.key) j.agent_id, k.key, j.task_id IS NOT NULL,
		       j.status = 'failed', j.id, j.description, j.updated_at, a.monitoring_scope_since
		FROM jobs j JOIN agents a ON a.id=j.agent_id
		CROSS JOIN LATERAL (SELECT CASE
		    WHEN j.task_id IS NOT NULL THEN 'task:' || j.task_id::text
		    WHEN j.script_id IS NOT NULL THEN 'script:' || j.script_id::text
		    ELSE 'adhoc' END AS key) k
		WHERE j.status IN ('completed', 'failed') AND j.updated_at >= $1
          AND j.agent_monitoring_scope_since = a.monitoring_scope_since
		ORDER BY j.agent_id, k.key, j.updated_at DESC, j.id DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JobOutcome
	for rows.Next() {
		var o JobOutcome
		if err := rows.Scan(&o.AgentID, &o.Key, &o.FromTask, &o.Failed, &o.JobID, &o.Description, &o.At, &o.MonitoringScopeSince); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// OpenRuleAlerts returns the open alerts server rules raised (source "rule"),
// so the evaluation can close those whose condition is gone.
func (s *Store) OpenRuleAlerts(ctx context.Context) ([]models.Alert, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+alertCols+` FROM alerts al WHERE al.status <> 'resolved' AND al.source_type = $1`, models.AlertSourceRule)
	if err != nil {
		return nil, err
	}
	return scanAlertRows(rows)
}

// ===================== Which rules reach a user's inbox =====================

// NotificationRuleFilter is a user's choice of which rules' alerts are mailed.
type NotificationRuleFilter struct {
	Mode            string   `json:"mode"` // all | selected
	IncludeDefaults bool     `json:"include_defaults"`
	CheckIDs        []string `json:"check_ids"`
}

// GetNotificationRuleFilter returns a user's choice; with none, all rules.
func (s *Store) GetNotificationRuleFilter(ctx context.Context, userID string) (NotificationRuleFilter, error) {
	f := NotificationRuleFilter{Mode: "all", IncludeDefaults: true, CheckIDs: []string{}}
	err := s.pool.QueryRow(ctx, `SELECT mode, include_defaults FROM notification_rule_filters WHERE user_id=$1`, userID).
		Scan(&f.Mode, &f.IncludeDefaults)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return f, err
	}
	rows, err := s.pool.Query(ctx, `SELECT check_id FROM notification_rule_selections WHERE user_id=$1 ORDER BY check_id`, userID)
	if err != nil {
		return f, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return f, err
		}
		f.CheckIDs = append(f.CheckIDs, id)
	}
	return f, rows.Err()
}

// SetNotificationRuleFilter replaces a user's choice. checkIDs must exist; the
// caller has already limited them to checks the user may see.
func (s *Store) SetNotificationRuleFilter(ctx context.Context, userID string, f NotificationRuleFilter) error {
	if f.Mode != "all" && f.Mode != "selected" {
		return fmt.Errorf("rules.mode must be all or selected")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO notification_rule_filters (user_id, mode, include_defaults, updated_at)
		VALUES ($1, $2, $3, now())
		ON CONFLICT (user_id) DO UPDATE SET mode=EXCLUDED.mode, include_defaults=EXCLUDED.include_defaults, updated_at=now()`,
		userID, f.Mode, f.IncludeDefaults); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM notification_rule_selections WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, id := range f.CheckIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO notification_rule_selections (user_id, check_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// PolicyHasRuleOverrides includes disabled and unreviewed rules: changing their
// policy is still changing a future exception to a parent rule.
func (s *Store) PolicyHasRuleOverrides(ctx context.Context, policyID string) (bool, error) {
	return policyHasRuleOverrides(ctx, s.pool, policyID)
}

func policyHasRuleOverrides(ctx context.Context, q dbQuerier, policyID string) (bool, error) {
	var found bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM checks c JOIN check_attachments att ON att.check_id=c.id
 WHERE att.policy_id=$1 AND c.type = ANY($2) AND c.config->>'override_parent' = 'true')`, policyID, models.ServerRuleTypes).Scan(&found)
	return found, err
}

// validateRuleOverrideTarget is shared by API and AI store writes. An unassigned
// policy can be prepared, but every assignment of an exception must be Client/Site.
func validateRuleOverrideTarget(ctx context.Context, q dbQuerier, c *models.Check) error {
	if !c.OverridesParent() {
		return nil
	}
	if len(c.Attachments) == 0 {
		return fmt.Errorf("override_parent requires a Client/Site policy rule")
	}
	policies := map[string]bool{}
	for _, a := range c.Attachments {
		if err := a.Validate(); err != nil {
			return err
		}
		if a.PolicyID == nil || a.AgentID != nil {
			return fmt.Errorf("override_parent requires a Client/Site policy rule")
		}
		policies[*a.PolicyID] = true
	}
	ids := make([]string, 0, len(policies))
	for id := range policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// API and AI edits already hold the check lock. Activation takes policy
	// then check locks, so never wait for a policy while holding its check.
	// A conflict rolls back the complete edit and can be retried by the caller.
	for _, id := range ids {
		var locked string
		if err := q.QueryRow(ctx, `SELECT id FROM policies WHERE id=$1 FOR UPDATE NOWAIT`, id).Scan(&locked); err != nil {
			return configLockError(err)
		}
	}
	var invalid bool
	if err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policy_assignments
 WHERE policy_id=ANY($1::uuid[]) AND scope_type NOT IN ('client','site'))`, ids).Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("override_parent policies may only be assigned to Client or Site")
	}
	return nil
}

// lockRulePolicy serializes assignment and check changes with each other and
// activation. The caller must hold this lock through validation and commit.
func lockRulePolicy(ctx context.Context, q dbQuerier, policyID string) error {
	var id string
	err := q.QueryRow(ctx, `SELECT id FROM policies WHERE id=$1 FOR UPDATE`, policyID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
