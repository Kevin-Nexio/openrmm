package store

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

// agentPlacesTx returns the site and department of each device, by its id.
func agentPlacesTx(ctx context.Context, tx pgx.Tx, ids []string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, COALESCE(site_id::text,'') || '/' || COALESCE(group_id::text,'')
		FROM agents WHERE id = ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	places := make(map[string]string, len(ids))
	for rows.Next() {
		var id, place string
		if err := rows.Scan(&id, &place); err != nil {
			return nil, err
		}
		places[id] = place
	}
	return places, rows.Err()
}

// commitMove commits a transaction that changed the site or department of
// devices, and gives each one that did change place the patch decisions of the
// new one. before is where they were (agentPlacesTx).
func (s *Store) commitMove(ctx context.Context, tx pgx.Tx, before map[string]string) error {
	ids := make([]string, 0, len(before))
	for id := range before {
		ids = append(ids, id)
	}
	after, err := agentPlacesTx(ctx, tx, ids)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	// The move is done, whatever happens to the request. The patches are not
	// part of its transaction because an install or a scan locks them before
	// the device, in the opposite order. A failure here installs nothing that
	// is declined: the claim checks the decision again (installableSQL).
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	for _, id := range ids {
		if after[id] == before[id] {
			continue
		}
		if err := s.followPatchDecisions(ctx, id); err != nil {
			log.Printf("patches: the decisions of the new place of device %s: %v", id, err)
		}
	}
	return nil
}

// followPatchDecisions puts the patches of a device in the state the decisions
// that cover it now call for: a decision for the place it left no longer
// counts, and a patch nobody decided on here is pending, for a policy or a
// person to approve. What is installing or installed stays, and a failed
// install changes only where the patch is declined.
func (s *Store) followPatchDecisions(ctx context.Context, agentID string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// A report holds this lock while it writes the same rows.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM agent_patch_scan_state WHERE agent_id=$1 FOR UPDATE`, agentID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE agent_patches ap SET status=d.status, error=''
			FROM (SELECT x.patch_id, `+decisionStatusOf("x.agent_id", "x.patch_id")+` AS status
				FROM agent_patches x WHERE x.agent_id=$1) d
			WHERE ap.agent_id=$1 AND ap.patch_id=d.patch_id AND ap.status<>d.status
			AND (ap.status IN ('missing','approved','excluded') OR (ap.status='failed' AND d.status='excluded'))`, agentID)
		return err
	})
}
