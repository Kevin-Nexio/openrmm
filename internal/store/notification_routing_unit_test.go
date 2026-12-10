package store

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/models"
)

func TestDecodeDeliveryContextPre048AndFailClosed(t *testing.T) {
	agentID := uuid.NewString()
	siteID := uuid.NewString()
	alertID := uuid.NewString()

	// Exact Migration 044 v1 payload (no "route" key) must decode cleanly as automatic.
	pre048 := json.RawMessage(`{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","site_id":"` + siteID + `","alert_id":"` + alertID + `","notification_seq":1,"source_type":"agent"}`)
	got, err := decodeDeliveryContext(pre048)
	if err != nil {
		t.Fatalf("pre-048 delivery context rejected: %v", err)
	}
	if got.Route.Mode != "automatic" || len(got.Route.UserIDs) != 0 {
		t.Fatalf("pre-048 route = %+v, want automatic", got.Route)
	}

	// Valid 200-recipient selected context must decode within 16KB limit.
	ids := make([]string, models.MaxNotificationRouteRecipients)
	for i := range ids {
		ids[i] = uuid.NewString()
	}
	full, err := json.Marshal(models.NotificationDeliveryContext{
		Version: 1, EventType: NotifyCheckFailed, AgentID: agentID, SiteID: siteID,
		AlertID: alertID, NotificationSeq: 2, SourceType: models.AlertSourceCheck,
		Route: models.NotificationRouteSnapshot{
			Mode: "selected", ScopeType: models.ScopeSite, ScopeID: siteID, Version: 3, UserIDs: ids,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeDeliveryContext(full); err != nil {
		t.Fatalf("valid max-recipient delivery context rejected: %v", err)
	}

	// Explicit null, empty object, unknown route field, non-canonical UUIDs must all fail closed.
	invalidCases := map[string]string{
		"route_null":         `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":null}`,
		"route_empty_obj":    `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{}}`,
		"route_unknown_key":  `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"automatic","extra":true}}`,
		"route_bad_mode":     `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"inherit"}}`,
		"urn_agent_id":       `{"version":1,"event_type":"agent_offline","agent_id":"urn:uuid:` + agentID + `","route":{"mode":"automatic"}}`,
		"upper_agent_id":     `{"version":1,"event_type":"agent_offline","agent_id":"` + strings.ToUpper(agentID) + `","route":{"mode":"automatic"}}`,
		"braced_site_id":     `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","site_id":"{` + siteID + `}","route":{"mode":"automatic"}}`,
		"urn_route_scope_id": `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"selected","scope_type":"site","scope_id":"urn:uuid:` + siteID + `","version":1}}`,
		"urn_route_user_id":  `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"selected","scope_type":"site","scope_id":"` + siteID + `","version":1,"user_ids":["urn:uuid:` + ids[0] + `"]}}`,
		"upper_route_user":   `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"selected","scope_type":"site","scope_id":"` + siteID + `","version":1,"user_ids":["` + strings.ToUpper(ids[0]) + `"]}}`,
		"trailing_tokens":    `{"version":1,"event_type":"agent_offline","agent_id":"` + agentID + `","route":{"mode":"automatic"}} {}`,
	}
	for name, raw := range invalidCases {
		if _, err := decodeDeliveryContext(json.RawMessage(raw)); err == nil {
			t.Errorf("case %s: expected decode failure, got nil", name)
		}
	}
}

func TestCanonicalRoutingUUID(t *testing.T) {
	id := uuid.NewString()
	got, err := canonicalRoutingUUID(strings.ToUpper(id))
	if err != nil || got != id {
		t.Fatalf("uppercase canonicalization = %q, %v; want %q", got, err, id)
	}
	for _, bad := range []string{
		"",
		"not-a-uuid",
		"urn:uuid:" + id,
		"{" + id + "}",
		strings.ReplaceAll(id, "-", ""),
	} {
		if _, err := canonicalRoutingUUID(bad); err == nil {
			t.Errorf("canonicalRoutingUUID(%q) succeeded, want error", bad)
		}
	}
}

func TestCanonicalRouteViewer(t *testing.T) {
	id := uuid.NewString()
	got, err := canonicalRouteViewer(models.NotificationRouteViewer{ScopeUserID: strings.ToUpper(id), Emails: true})
	if err != nil || got.ScopeUserID != id || !got.Emails {
		t.Fatalf("canonical viewer = %+v %v", got, err)
	}
	if got, err = canonicalRouteViewer(models.NotificationRouteViewer{}); err != nil || got.ScopeUserID != "" || got.Emails {
		t.Fatalf("unrestricted viewer = %+v %v", got, err)
	}
	if _, err = canonicalRouteViewer(models.NotificationRouteViewer{ScopeUserID: "urn:uuid:" + id}); err == nil {
		t.Fatal("non-canonical viewer accepted")
	}
}

// A restricted editor's save stores its picks plus the selected accounts outside
// its view; the stored set is never empty in selected mode nor over the limit.
func TestRouteSelectionKeepsHiddenRecipients(t *testing.T) {
	a, b, hidden := uuid.NewString(), uuid.NewString(), uuid.NewString()
	got, err := routeSelection(models.NotificationRouteUpdate{Mode: "selected", UserIDs: []string{b, a}}, []string{hidden, a})
	want := []string{a, b, hidden}
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("merged selection = %v %v, want %v", got, err, want)
	}
	if got, err = routeSelection(models.NotificationRouteUpdate{Mode: "selected", UserIDs: []string{}}, []string{hidden}); err != nil || !slices.Equal(got, []string{hidden}) {
		t.Fatalf("only hidden kept = %v %v", got, err)
	}
	if got, err = routeSelection(models.NotificationRouteUpdate{Mode: "inherit"}, []string{hidden}); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("inherit stores accounts: %v %v", got, err)
	}
	if _, err = routeSelection(models.NotificationRouteUpdate{Mode: "selected", UserIDs: []string{}}, nil); !errors.Is(err, ErrNotificationRouteEmpty) {
		t.Fatalf("empty selection = %v, want ErrNotificationRouteEmpty", err)
	}
	picks := make([]string, models.MaxNotificationRouteRecipients)
	for i := range picks {
		picks[i] = uuid.NewString()
	}
	if got, err = routeSelection(models.NotificationRouteUpdate{Mode: "selected", UserIDs: picks}, picks[:5]); err != nil || len(got) != models.MaxNotificationRouteRecipients {
		t.Fatalf("overlap counted twice: %d %v", len(got), err)
	}
	if _, err = routeSelection(models.NotificationRouteUpdate{Mode: "selected", UserIDs: picks}, []string{hidden}); !errors.Is(err, ErrNotificationRouteTooLarge) {
		t.Fatalf("over the limit with kept accounts = %v, want ErrNotificationRouteTooLarge", err)
	}
}
