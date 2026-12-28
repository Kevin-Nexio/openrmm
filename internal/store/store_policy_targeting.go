package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/p1ngu/rmm/internal/models"
)

// Policy reach (docs/10, RFC #258).
//
// Whether a policy reaches a device used to be spelled out in each query that
// needed it — effective tasks and checks, the check scheduler, "run now", the
// devices a check covers, the server rule governing a device, the sweep that
// closes inapplicable alerts — and every change (the department scope, the
// on/off switch) had to be made in all of them. These fragments are the one
// definition: an assignment reaches a device when its scope covers it and the
// device matches its OS and role filters; a policy excludes a device when one
// of its exceptions covers it; a policy reaches a device when it is switched
// on, one of its assignments reaches it, and it does not exclude it.

// deviceOSSQL is a device's OS in the filter vocabulary (darwin is macos).
func deviceOSSQL(a string) string {
	return `(CASE ` + a + `.os WHEN 'darwin' THEN 'macos' ELSE ` + a + `.os END)`
}

// deviceRoleSQL is a device's role in effect: the override when set.
func deviceRoleSQL(a string) string {
	return `COALESCE(NULLIF(` + a + `.role_override, ''), ` + a + `.os_role)`
}

// scopeCoversSQL is true when the scope of row r (scope_type and scope_id, of
// an assignment or an exception) covers device a: the device itself, or the
// department, site or client it belongs to now.
func scopeCoversSQL(r, a string) string {
	return `((` + r + `.scope_type = 'agent'  AND ` + r + `.scope_id = ` + a + `.id)
	   OR (` + r + `.scope_type = 'group'  AND ` + r + `.scope_id = ` + a + `.group_id)
	   OR (` + r + `.scope_type = 'site'   AND ` + r + `.scope_id = ` + a + `.site_id)
	   OR (` + r + `.scope_type = 'client' AND ` + r + `.scope_id = (SELECT rs.client_id FROM sites rs WHERE rs.id = ` + a + `.site_id)))`
}

// policyExcludesSQL is true when the policy (or patch policy) whose id is the
// SQL expression policyID leaves device a out. An exception always wins: no
// assignment, however narrow, brings the device back.
func policyExcludesSQL(patch bool, policyID, a string) string {
	return `EXISTS (SELECT 1 FROM ` + exclusionTable(patch) + ` xcl WHERE xcl.policy_id = ` + policyID + ` AND ` + scopeCoversSQL("xcl", a) + `)`
}

// assignmentReachesSQL is true when assignment pa (of either assignment
// table) reaches device a.
func assignmentReachesSQL(pa, a string) string {
	return `(` + pa + `.scope_type = 'global' OR ` + scopeCoversSQL(pa, a) + `)
	  AND (` + pa + `.os = '' OR ` + pa + `.os = ` + deviceOSSQL(a) + `)
	  AND (` + pa + `.role = '' OR ` + pa + `.role = ` + deviceRoleSQL(a) + `)`
}

// policiesReachingSQL selects the ids of the switched-on policies that reach
// device a and do not exclude it.
func policiesReachingSQL(a string) string {
	return `(SELECT rpa.policy_id FROM policy_assignments rpa
	  WHERE rpa.policy_id IN ` + activePoliciesSQL + ` AND ` + assignmentReachesSQL("rpa", a) + `
	    AND NOT ` + policyExcludesSQL(false, "rpa.policy_id", a) + `)`
}

// patchPolicyReachesSQL is true when patch policy pp reaches device a (its
// switch is checked by the caller).
func patchPolicyReachesSQL(pp, a string) string {
	return `(EXISTS (SELECT 1 FROM patch_policy_assignments ppa WHERE ppa.policy_id = ` + pp + `.id AND ` + assignmentReachesSQL("ppa", a) + `)
	  AND NOT ` + policyExcludesSQL(true, pp+".id", a) + `)`
}

// ErrInvalidTarget refuses an unknown OS or role filter, or a role override.
var ErrInvalidTarget = errors.New("os must be windows, macos or linux and role workstation or server (or empty for any)")

// PolicyExclusion is models.PolicyExclusion.
type PolicyExclusion = models.PolicyExclusion

// exclusionTable names the exclusion table of a policy kind; it is never
// built from input.
func exclusionTable(patch bool) string {
	if patch {
		return "patch_policy_exclusions"
	}
	return "policy_exclusions"
}

// ListExclusions returns the clients, sites, departments and devices a policy
// (or patch policy) leaves out, widest first.
func (s *Store) ListExclusions(ctx context.Context, patch bool, policyID string) ([]PolicyExclusion, error) {
	return listExclusions(ctx, s.pool, patch, policyID)
}

func listExclusions(ctx context.Context, q dbQuerier, patch bool, policyID string) ([]PolicyExclusion, error) {
	rows, err := q.Query(ctx, `SELECT e.scope_type, e.scope_id::text, COALESCE(c.name, s.name, g.name, a.hostname, '') AS exclusion_name,
		  e.created_by, to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM `+exclusionTable(patch)+` e
		LEFT JOIN clients c ON e.scope_type = 'client' AND c.id = e.scope_id
		LEFT JOIN sites s ON e.scope_type = 'site' AND s.id = e.scope_id
		LEFT JOIN device_groups g ON e.scope_type = 'group' AND g.id = e.scope_id
		LEFT JOIN agents a ON e.scope_type = 'agent' AND a.id = e.scope_id
		WHERE e.policy_id = $1
		ORDER BY CASE e.scope_type WHEN 'client' THEN 0 WHEN 'site' THEN 1 WHEN 'group' THEN 2 ELSE 3 END, exclusion_name, e.scope_id`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PolicyExclusion{}
	for rows.Next() {
		var e PolicyExclusion
		if err := rows.Scan(&e.ScopeType, &e.ScopeID, &e.Name, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		if e.ScopeType == models.ScopeAgent {
			e.AgentID, e.Hostname = e.ScopeID, e.Name
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddExclusion leaves a client, site, department or device out of a policy (or
// patch policy). Excluding the same one twice is not an error.
func (s *Store) AddExclusion(ctx context.Context, patch bool, policyID string, scope models.ScopeRef, actor string) error {
	return addExclusion(ctx, s.pool, patch, policyID, scope, actor)
}

func addExclusion(ctx context.Context, q dbQuerier, patch bool, policyID string, scope models.ScopeRef, actor string) error {
	if err := scope.ValidateException(); err != nil {
		return err
	}
	_, err := q.Exec(ctx, `INSERT INTO `+exclusionTable(patch)+` (policy_id, scope_type, scope_id, created_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT DO NOTHING`, policyID, scope.ScopeType, scope.ScopeID, actor)
	return err
}

// RemoveExclusion takes one exception back. Another one that still covers the
// same devices keeps them out.
func (s *Store) RemoveExclusion(ctx context.Context, patch bool, policyID string, scope models.ScopeRef) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM `+exclusionTable(patch)+` WHERE policy_id=$1 AND scope_type=$2 AND scope_id=$3`,
		policyID, scope.ScopeType, scope.ScopeID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ExceptionVisibleToUser reports whether a restricted user may see an
// exception: it covers a device of theirs, which the exception then concerns
// (as with an assignment), or it is a scope they control, which may hold no
// device yet.
func (s *Store) ExceptionVisibleToUser(ctx context.Context, userID string, scope models.ScopeRef) (bool, error) {
	ok, err := s.ScopeIntersectsUser(ctx, userID, scope.ScopeType, scope.ScopeID)
	if err != nil || ok {
		return ok, err
	}
	return s.ScopeAllowedForUser(ctx, userID, scope.ScopeType, scope.ScopeID)
}

// SetAgentRoleOverride sets (or, with an empty role, clears) an
// administrator's correction of a device's role.
func (s *Store) SetAgentRoleOverride(ctx context.Context, agentID, role string) (*models.Agent, error) {
	if !models.ValidTargetFilter("", role) {
		return nil, ErrInvalidTarget
	}
	tag, err := s.pool.Exec(ctx, `UPDATE agents SET role_override=$2 WHERE id=$1`, agentID, role)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetAgent(ctx, agentID)
}

// detectedRole derives the role an inventory snapshot implies for a device of
// the OS it enrolled with. The snapshot's own "os" is not used: it is what the
// device says, while the enrolled OS is what assignments filter on. "" means
// the snapshot implies no role (Linux, or nothing to go on).
func detectedRole(enrolledOS string, data []byte) string {
	var inv struct {
		Platform       string `json:"platform"`
		PlatformFamily string `json:"platform_family"`
	}
	if enrolledOS == "" || json.Unmarshal(data, &inv) != nil {
		return ""
	}
	return models.DetectRole(enrolledOS, inv.Platform, inv.PlatformFamily)
}

// validateAssignmentTarget checks an assignment's filters and global scope.
func validateAssignmentTarget(scopeType, scopeID, os, role string) error {
	if !models.ValidTargetFilter(os, role) {
		return ErrInvalidTarget
	}
	if scopeType == models.ScopeGlobal && scopeID != models.GlobalScopeID {
		return fmt.Errorf("a global assignment has scope id %s", models.GlobalScopeID)
	}
	return nil
}
