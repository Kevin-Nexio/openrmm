package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/protocol"
)

// ObserveReboot changes pending only on a conclusive OS observation, or clears
// a patch-only pending flag when a platform that cannot report OS not_required
// (e.g. non-Debian Linux or macOS) proves a real boot change via boot_id.
// Unknown retains an OS-derived pending flag/since while recording the check.
func (s *Store) ObserveReboot(ctx context.Context, id string, report *protocol.RebootStatus) error {
	if report == nil {
		return nil
	}
	if !report.Valid() {
		return errors.New("invalid reboot observation")
	}
	r := report.Clean()
	_, err := s.pool.Exec(ctx, `UPDATE agents SET
 reboot_status=$2, reboot_reason=$3, reboot_checked_at=now(),
 reboot_observed_at=CASE WHEN reboot_boot_id<>'' AND $4<>'' AND reboot_boot_id<>$4 THEN now() ELSE reboot_observed_at END,
 reboot_boot_id=CASE WHEN $4<>'' THEN $4 ELSE reboot_boot_id END,
 reboot_patch_required=CASE
  WHEN $2='not_required' THEN FALSE
  WHEN $2='unknown' AND reboot_status='unknown' AND reboot_patch_required AND reboot_boot_id<>'' AND $4<>'' AND reboot_boot_id<>$4 THEN FALSE
  ELSE reboot_patch_required
 END,
 reboot_patch_required_at=CASE
  WHEN $2='not_required' THEN NULL
  WHEN $2='unknown' AND reboot_status='unknown' AND reboot_patch_required AND reboot_boot_id<>'' AND $4<>'' AND reboot_boot_id<>$4 THEN NULL
  ELSE reboot_patch_required_at
 END,
 reboot_pending=CASE
  WHEN $2='unknown' AND reboot_status='unknown' AND reboot_patch_required AND reboot_boot_id<>'' AND $4<>'' AND reboot_boot_id<>$4 THEN FALSE
  WHEN $2='unknown' THEN reboot_pending
  ELSE $2='required'
 END,
 reboot_pending_since=CASE
  WHEN $2='unknown' AND reboot_status='unknown' AND reboot_patch_required AND reboot_boot_id<>'' AND $4<>'' AND reboot_boot_id<>$4 THEN NULL
  WHEN $2='unknown' THEN reboot_pending_since
  WHEN $2='required' THEN COALESCE(reboot_pending_since,now())
  ELSE NULL
 END
 WHERE id=$1 AND revoked_at IS NULL`, id, r.Status, r.Reason, r.BootID)
	return err
}

// ClaimRebootRequest gives one dispatcher a 15-minute reservation, across
// scheduler ticks and concurrent human requests. A failed send releases it.
func (s *Store) ClaimRebootRequest(ctx context.Context, id string) (string, error) {
	return s.claimRebootRequest(ctx, id, false)
}

// ClaimAutomaticRebootRequest permits only one delivered automatic request per
// pending OS episode or distinct patch-install result, even after the manual
// retry cooldown has elapsed.
func (s *Store) ClaimAutomaticRebootRequest(ctx context.Context, id string) (string, error) {
	return s.claimRebootRequest(ctx, id, true)
}

func (s *Store) claimRebootRequest(ctx context.Context, id string, automatic bool) (string, error) {
	token := uuid.NewString()
	result, err := s.pool.Exec(ctx, `UPDATE agents SET
 reboot_request_previous_at=reboot_requested_at,
 reboot_requested_at=GREATEST(clock_timestamp(), COALESCE(reboot_pending_since, '-infinity'::timestamptz), COALESCE(reboot_patch_required_at, '-infinity'::timestamptz)),
 reboot_request_id=$2
 WHERE id=$1 AND revoked_at IS NULL AND (reboot_requested_at IS NULL OR reboot_requested_at<clock_timestamp()-interval '15 minutes')
 AND (NOT $3 OR (reboot_pending AND (reboot_patch_required OR (reboot_status='required' AND reboot_checked_at>clock_timestamp()-interval '2 minutes')) AND (reboot_requested_at IS NULL OR reboot_requested_at<GREATEST(reboot_pending_since,reboot_patch_required_at)) AND `+noPatchInstallSQL+`))`, id, token, automatic)
	if err != nil {
		return "", err
	}
	if result.RowsAffected() == 0 {
		return "", ErrConflict
	}
	return token, nil
}

func (s *Store) ReleaseRebootRequest(ctx context.Context, id, token string) error {
	_, err := s.pool.Exec(ctx, `UPDATE agents SET reboot_requested_at=reboot_request_previous_at,reboot_request_previous_at=NULL,reboot_request_id='' WHERE id=$1 AND reboot_request_id=$2`, id, token)
	return err
}

// noPatchInstallSQL is true for an "agents" row with no patch install running:
// none of its patches is installing under a request whose result is still due.
// The agent holds a restart until its install ends, which for a Windows feature
// update can be hours later and outside the maintenance window, so an automatic
// restart is not sent meanwhile. Seven hours cover the agent's limits for one
// request of patches and one of feature updates; an older request is from an
// agent that never answered.
const noPatchInstallSQL = `NOT EXISTS (SELECT 1 FROM agent_patches ap
  JOIN agent_reboot_patch_results r ON r.agent_id=ap.agent_id AND r.request_id=ap.install_request_id
  WHERE ap.agent_id=agents.id AND ap.status='installing' AND r.recorded_at IS NULL
  AND r.dispatched_at>clock_timestamp()-interval '7 hours')`

// Automatic reboot accepts a fresh positive OS observation or a patch result.
// Neither source permits repeated requests for the same observation/result.
func (s *Store) RebootEligibleAgents(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM agents WHERE revoked_at IS NULL AND reboot_pending AND (reboot_patch_required OR (reboot_status='required' AND reboot_checked_at>clock_timestamp()-interval '2 minutes'))
 AND (reboot_requested_at IS NULL OR reboot_requested_at<GREATEST(reboot_pending_since,reboot_patch_required_at)) AND `+noPatchInstallSQL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
