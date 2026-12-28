package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/p1ngu/rmm/internal/models"
)

var (
	ErrNotificationRecipients = errors.New("some recipients are unavailable for this scope")
	// ErrNotificationRouteEmpty refuses a selected route that would store no account.
	ErrNotificationRouteEmpty = errors.New("selected mode requires recipients")
	// ErrNotificationRouteTooLarge refuses a save whose picks, plus the accounts
	// kept for a restricted editor, exceed the recipient limit.
	ErrNotificationRouteTooLarge = fmt.Errorf("at most %d recipients", models.MaxNotificationRouteRecipients)
)

func canonicalRoutingUUID(id string) (string, error) {
	u, err := uuid.Parse(id)
	if err != nil || u.String() != strings.ToLower(id) {
		return "", fmt.Errorf("invalid scope ID")
	}
	return u.String(), nil
}

func canonicalRouteViewer(viewer models.NotificationRouteViewer) (models.NotificationRouteViewer, error) {
	if viewer.ScopeUserID == "" {
		return viewer, nil
	}
	id, err := canonicalRoutingUUID(viewer.ScopeUserID)
	if err != nil {
		return viewer, err
	}
	viewer.ScopeUserID = id
	return viewer, nil
}

func routingTarget(ctx context.Context, q dbQuerier, scopeType, scopeID string, lock bool) (clientID, siteID, name string, err error) {
	suffix := ""
	if lock {
		suffix = " FOR UPDATE"
	}
	switch scopeType {
	case models.ScopeClient:
		clientID = scopeID
		err = q.QueryRow(ctx, `SELECT name FROM clients WHERE id=$1`+suffix, scopeID).Scan(&name)
	case models.ScopeSite:
		siteID = scopeID
		err = q.QueryRow(ctx, `SELECT client_id,name FROM sites WHERE id=$1`+suffix, scopeID).Scan(&clientID, &name)
	default:
		err = fmt.Errorf("invalid notification routing scope")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

// One statement resolves Site before Client and reads its complete recipient set
// from the same MVCC snapshot. Returning inherit retains version tombstones.
func effectiveNotificationRoute(ctx context.Context, q dbQuerier, clientID, siteID string) (models.NotificationRouteSnapshot, string, error) {
	route := models.NotificationRouteSnapshot{Mode: "automatic"}
	var name string
	err := q.QueryRow(ctx, `SELECT 'selected',CASE WHEN nr.site_id IS NOT NULL THEN 'site' ELSE 'client' END,
 COALESCE(nr.site_id,nr.client_id),nr.version,COALESCE(si.name,cl.name,''),
 ARRAY(SELECT user_id::text FROM notification_route_users WHERE route_id=nr.id ORDER BY user_id)
 FROM notification_routes nr LEFT JOIN sites si ON si.id=nr.site_id LEFT JOIN clients cl ON cl.id=nr.client_id
 WHERE nr.mode='selected' AND (nr.site_id=$2 OR nr.client_id=$1)
 ORDER BY CASE WHEN nr.site_id IS NOT NULL THEN 0 ELSE 1 END LIMIT 1`, notificationUUID(clientID), notificationUUID(siteID)).
		Scan(&route.Mode, &route.ScopeType, &route.ScopeID, &route.Version, &name, &route.UserIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return models.NotificationRouteSnapshot{Mode: "automatic"}, "", nil
	}
	return route, name, err
}

// This scope intersection also works for empty sites/departments. A narrower
// recipient is eligible as a candidate, but delivery still checks each incident.
const routeRecipientIntersection = `(NOT EXISTS(SELECT 1 FROM user_scopes us WHERE us.user_id=u.id)
 OR EXISTS(SELECT 1 FROM user_scopes us WHERE us.user_id=u.id AND (
 (us.scope_type='client' AND us.scope_id=$1)
 OR (us.scope_type='site' AND EXISTS(SELECT 1 FROM sites si WHERE si.id=us.scope_id AND si.client_id=$1 AND ($2::uuid IS NULL OR si.id=$2)))
 OR (us.scope_type='group' AND EXISTS(SELECT 1 FROM device_groups g JOIN sites si ON si.id=g.site_id WHERE g.id=us.scope_id AND si.client_id=$1 AND ($2::uuid IS NULL OR si.id=$2)))
 OR (us.scope_type='agent' AND EXISTS(SELECT 1 FROM agents a JOIN sites si ON si.id=a.site_id WHERE a.id=us.scope_id AND si.client_id=$1 AND ($2::uuid IS NULL OR si.id=$2)))
 )))`

// Scoped managers may only view or pick accounts whose scopes are wholly
// contained within the caller's own access scope (or themselves), mirroring
// listUsers/userManageAllowed so restricted callers cannot enumerate global
// admins, parent-Client accounts, or cross-tenant accounts.
const routeRecipientCallerVisible = `($6::uuid IS NULL
 OR NOT EXISTS(SELECT 1 FROM user_scopes WHERE user_id=$6)
 OR u.id=$6
 OR (EXISTS(SELECT 1 FROM user_scopes WHERE user_id=u.id)
  AND NOT EXISTS(SELECT 1 FROM user_scopes tus WHERE tus.user_id=u.id AND NOT EXISTS(
   SELECT 1 FROM user_scopes cus WHERE cus.user_id=$6 AND (
    (tus.scope_type='client' AND cus.scope_type='client' AND cus.scope_id=tus.scope_id)
    OR (tus.scope_type='site' AND (
     (cus.scope_type='site' AND cus.scope_id=tus.scope_id)
     OR (cus.scope_type='client' AND cus.scope_id=(SELECT si.client_id FROM sites si WHERE si.id=tus.scope_id))
    ))
    OR (tus.scope_type='group' AND (
     (cus.scope_type='group' AND cus.scope_id=tus.scope_id)
     OR (cus.scope_type='site' AND cus.scope_id=(SELECT g.site_id FROM device_groups g WHERE g.id=tus.scope_id))
     OR (cus.scope_type='client' AND cus.scope_id=(SELECT si.client_id FROM device_groups g JOIN sites si ON si.id=g.site_id WHERE g.id=tus.scope_id))
    ))
    OR (tus.scope_type='agent' AND (
     (cus.scope_type='agent' AND cus.scope_id=tus.scope_id)
     OR (cus.scope_type='group' AND cus.scope_id=(SELECT a.group_id FROM agents a WHERE a.id=tus.scope_id))
     OR (cus.scope_type='site' AND cus.scope_id=(SELECT a.site_id FROM agents a WHERE a.id=tus.scope_id))
     OR (cus.scope_type='client' AND cus.scope_id=(SELECT si.client_id FROM agents a JOIN sites si ON si.id=a.site_id WHERE a.id=tus.scope_id))
    ))
   )
  ))))`

// routeRecipients returns the eligible accounts the viewer may see. Addresses
// are returned, and matched by the search, only when viewer.Emails is set: a
// viewer without users.manage can neither read nor probe them.
func routeRecipients(ctx context.Context, q dbQuerier, clientID, siteID string, viewer models.NotificationRouteViewer, search string, ids []string, onlyIDs bool) ([]models.NotificationRouteRecipient, error) {
	if ids == nil {
		ids = []string{}
	}
	rows, err := q.Query(ctx, `SELECT u.id,u.username,CASE WHEN $7::boolean THEN u.email ELSE '' END FROM users u
 WHERE u.disabled_at IS NULL AND u.email IS NOT NULL AND u.email<>''
 AND EXISTS(SELECT 1 FROM role_permissions rp WHERE rp.role_key=u.role AND rp.permission='alerts.view')
 AND `+routeRecipientIntersection+`
 AND `+routeRecipientCallerVisible+`
 AND (NOT $3 OR u.id=ANY($4::uuid[]))
 AND ($5='' OR strpos(lower(u.username),lower($5))>0 OR ($7::boolean AND strpos(lower(u.email),lower($5))>0))
 ORDER BY lower(u.username),u.id LIMIT 201`, notificationUUID(clientID), notificationUUID(siteID), onlyIDs, ids, search, notificationUUID(viewer.ScopeUserID), viewer.Emails)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NotificationRouteRecipient{}
	for rows.Next() {
		var r models.NotificationRouteRecipient
		if err = rows.Scan(&r.ID, &r.Username, &r.Email); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) NotificationRouteRecipientOptions(ctx context.Context, scopeType, scopeID string, viewer models.NotificationRouteViewer, search string) ([]models.NotificationRouteRecipient, bool, error) {
	if !utf8.ValidString(search) || strings.ContainsRune(search, 0) || utf8.RuneCountInString(search) > 200 {
		return nil, false, fmt.Errorf("invalid recipient search")
	}
	scopeID, err := canonicalRoutingUUID(scopeID)
	if err != nil {
		return nil, false, err
	}
	if viewer, err = canonicalRouteViewer(viewer); err != nil {
		return nil, false, err
	}
	clientID, siteID, _, err := routingTarget(ctx, s.pool, scopeType, scopeID, false)
	if err != nil {
		return nil, false, err
	}
	users, err := routeRecipients(ctx, s.pool, clientID, siteID, viewer, strings.TrimSpace(search), nil, false)
	more := len(users) > 200
	if more {
		users = users[:200]
	}
	return users, more, err
}

// routeAudience splits a stored selection for one viewer: the accounts it may
// see, the eligible accounts outside its view (they still receive alerts), and
// how many accounts can no longer receive these alerts for the target.
func routeAudience(ctx context.Context, q dbQuerier, clientID, siteID string, viewer models.NotificationRouteViewer, ids []string) (visible []models.NotificationRouteRecipient, hidden []string, unavailable int, err error) {
	if visible, err = routeRecipients(ctx, q, clientID, siteID, viewer, "", ids, true); err != nil {
		return nil, nil, 0, err
	}
	eligible := visible
	if viewer.ScopeUserID != "" && len(visible) < len(ids) {
		// Unrestricted eligibility read; only IDs and a count leave this function.
		if eligible, err = routeRecipients(ctx, q, clientID, siteID, models.NotificationRouteViewer{}, "", ids, true); err != nil {
			return nil, nil, 0, err
		}
	}
	shown := make(map[string]bool, len(visible))
	for _, u := range visible {
		shown[u.ID] = true
	}
	for _, u := range eligible {
		if !shown[u.ID] {
			hidden = append(hidden, u.ID)
		}
	}
	return visible, hidden, len(ids) - len(eligible), nil
}

func notificationRoutingView(ctx context.Context, q dbQuerier, scopeType, scopeID string, viewer models.NotificationRouteViewer) (*models.NotificationRoutingView, error) {
	clientID, siteID, _, err := routingTarget(ctx, q, scopeType, scopeID, false)
	if err != nil {
		return nil, err
	}
	result := &models.NotificationRoutingView{Local: models.NotificationRouteView{Mode: "inherit", UserIDs: []string{}, Recipients: []models.NotificationRouteRecipient{}}}
	var ids []string
	err = q.QueryRow(ctx, `SELECT mode,version,ARRAY(SELECT user_id::text FROM notification_route_users WHERE route_id=nr.id ORDER BY user_id)
 FROM notification_routes nr WHERE ($1='client' AND client_id=$2) OR ($1='site' AND site_id=$2)`, scopeType, scopeID).Scan(&result.Local.Mode, &result.Local.Version, &ids)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	users, hidden, unavailable, err := routeAudience(ctx, q, clientID, siteID, viewer, ids)
	if err != nil {
		return nil, err
	}
	result.Local.Recipients = users
	for _, u := range users {
		result.Local.UserIDs = append(result.Local.UserIDs, u.ID)
	}
	result.Local.HiddenCount = len(hidden)
	result.Local.UnavailableCount = unavailable
	effective, name, err := effectiveNotificationRoute(ctx, q, clientID, siteID)
	if err != nil {
		return nil, err
	}
	users, hidden, unavailable, err = routeAudience(ctx, q, clientID, siteID, viewer, effective.UserIDs)
	if err != nil {
		return nil, err
	}
	result.Effective = models.EffectiveNotificationRouteView{Mode: effective.Mode, ScopeType: effective.ScopeType, ScopeID: effective.ScopeID, SourceName: name, Version: effective.Version, Recipients: users, HiddenCount: len(hidden), UnavailableCount: unavailable}
	return result, nil
}

func (s *Store) GetNotificationRouting(ctx context.Context, scopeType, scopeID string, viewer models.NotificationRouteViewer) (*models.NotificationRoutingView, error) {
	scopeID, err := canonicalRoutingUUID(scopeID)
	if err != nil {
		return nil, err
	}
	if viewer, err = canonicalRouteViewer(viewer); err != nil {
		return nil, err
	}
	// Configuration, inherited origin and visible labels belong to one read snapshot.
	tx, err := s.connections.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer rollbackTx(ctx, tx)
	result, err := notificationRoutingView(ctx, tx, scopeType, scopeID, viewer)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// routeSelection is the account set a save stores: the editor's picks plus the
// eligible selected accounts outside its view, which it can neither see nor
// remove. Switching to inherit stores none.
func routeSelection(update models.NotificationRouteUpdate, kept []string) ([]string, error) {
	if update.Mode != "selected" {
		return []string{}, nil
	}
	ids := append(append([]string{}, update.UserIDs...), kept...)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return nil, ErrNotificationRouteEmpty
	}
	if len(ids) > models.MaxNotificationRouteRecipients {
		return nil, ErrNotificationRouteTooLarge
	}
	return ids, nil
}

func (s *Store) UpdateNotificationRouting(ctx context.Context, scopeType, scopeID string, viewer models.NotificationRouteViewer, actor string, expected int64, update models.NotificationRouteUpdate) (*models.NotificationRoutingView, error) {
	if expected < 0 {
		return nil, fmt.Errorf("expected_version must be nonnegative")
	}
	scopeID, err := canonicalRoutingUUID(scopeID)
	if err != nil {
		return nil, err
	}
	if viewer, err = canonicalRouteViewer(viewer); err != nil {
		return nil, err
	}
	if err := update.Validate(); err != nil {
		return nil, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollbackTx(ctx, tx)
	clientID, siteID, targetName, err := routingTarget(ctx, tx, scopeType, scopeID, true)
	if err != nil {
		return nil, err
	}
	var routeID, prevMode string
	var version int64
	var stored []string
	err = tx.QueryRow(ctx, `SELECT id,mode,version,ARRAY(SELECT user_id::text FROM notification_route_users WHERE route_id=nr.id ORDER BY user_id)
 FROM notification_routes nr WHERE ($1='client' AND client_id=$2) OR ($1='site' AND site_id=$2)`, scopeType, scopeID).Scan(&routeID, &prevMode, &version, &stored)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if version != expected {
		return nil, ErrConflict
	}
	// A restricted editor changes only the part of a selection it can see. The
	// stored accounts outside its view are re-read below and kept while eligible.
	keepHidden := update.Mode == "selected" && prevMode == "selected" && viewer.ScopeUserID != "" && len(stored) > 0
	locked := update.UserIDs
	if keepHidden {
		locked = append(append([]string{}, update.UserIDs...), stored...)
	}
	// Lock candidate users in sorted UUID order before reading eligibility or
	// mutating notification_route_users: matches DeleteUser's users -> child lock
	// order (preventing AB-BA deadlocks) and closes READ COMMITTED TOCTOU races
	// against concurrent disable, role, email, or scope changes.
	if len(locked) > 0 {
		if _, err = tx.Exec(ctx, `SELECT id FROM users WHERE id=ANY($1::uuid[]) ORDER BY id FOR SHARE`, locked); err != nil {
			return nil, err
		}
	}
	users, err := routeRecipients(ctx, tx, clientID, siteID, viewer, "", update.UserIDs, true)
	if err != nil {
		return nil, err
	}
	if len(users) != len(update.UserIDs) {
		return nil, ErrNotificationRecipients
	}
	var kept []string
	if keepHidden {
		if _, kept, _, err = routeAudience(ctx, tx, clientID, siteID, viewer, stored); err != nil {
			return nil, err
		}
	}
	selection, err := routeSelection(update, kept)
	if err != nil {
		return nil, err
	}
	if routeID == "" {
		routeID = newID()
		var client, site any
		if scopeType == models.ScopeClient {
			client = scopeID
		} else {
			site = scopeID
		}
		_, err = tx.Exec(ctx, `INSERT INTO notification_routes(id,client_id,site_id,mode,version,updated_by) VALUES($1,$2,$3,$4,1,$5)`, routeID, client, site, update.Mode, actor)
	} else {
		_, err = tx.Exec(ctx, `UPDATE notification_routes SET mode=$2,version=version+1,updated_at=clock_timestamp(),updated_by=$3 WHERE id=$1`, routeID, update.Mode, actor)
	}
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM notification_route_users WHERE route_id=$1`, routeID); err != nil {
		return nil, err
	}
	for _, id := range selection {
		if _, err = tx.Exec(ctx, `INSERT INTO notification_route_users(route_id,user_id) VALUES($1,$2)`, routeID, id); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23503" {
				return nil, ErrNotificationRecipients
			}
			return nil, err
		}
	}
	// Build the response before taking the global audit_log_chain advisory lock
	// so audit writing stays strictly the final statement before commit.
	result, err := notificationRoutingView(ctx, tx, scopeType, scopeID, viewer)
	if err != nil {
		return nil, err
	}
	detail, _ := json.Marshal(map[string]any{
		"scope_type":        scopeType,
		"name":              targetName,
		"version":           version + 1,
		"previous_mode":     prevMode,
		"changed_fields":    []string{"mode", "recipients"},
		"mode":              update.Mode,
		"recipient_count":   len(selection),
		"kept_hidden_count": len(kept),
		"user_ids":          selection,
	})
	if err = s.addAuditTx(ctx, tx, actor, "notification.routing.update", scopeID, detail); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

func validateNotificationRouteSnapshot(route models.NotificationRouteSnapshot) error {
	if route.Mode == "automatic" {
		if len(route.UserIDs) != 0 || route.ScopeType != "" || route.ScopeID != "" || route.Version != 0 {
			return fmt.Errorf("invalid automatic route")
		}
		return nil
	}
	if route.Mode != "selected" || (route.ScopeType != models.ScopeClient && route.ScopeType != models.ScopeSite) || route.Version < 1 || len(route.UserIDs) > models.MaxNotificationRouteRecipients {
		return fmt.Errorf("invalid selected route")
	}
	if u, err := uuid.Parse(route.ScopeID); err != nil || u.String() != route.ScopeID {
		return fmt.Errorf("invalid route origin")
	}
	seen := map[string]bool{}
	for _, id := range route.UserIDs {
		u, err := uuid.Parse(id)
		if err != nil || u.String() != id || seen[u.String()] {
			return fmt.Errorf("invalid route recipient")
		}
		seen[u.String()] = true
	}
	return nil
}

func decodeNotificationRouteSnapshot(raw json.RawMessage) (models.NotificationRouteSnapshot, error) {
	var route models.NotificationRouteSnapshot
	if len(raw) > 16384 {
		return route, fmt.Errorf("notification route snapshot too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&route); err != nil {
		return route, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return route, fmt.Errorf("invalid trailing route snapshot")
	}
	if err := validateNotificationRouteSnapshot(route); err != nil {
		return route, err
	}
	return route, nil
}
