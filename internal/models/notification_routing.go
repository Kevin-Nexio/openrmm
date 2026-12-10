package models

import (
	"fmt"
	"github.com/google/uuid"
	"sort"
)

const MaxNotificationRouteRecipients = 200

type NotificationRouteUpdate struct {
	Mode    string   `json:"mode"`
	UserIDs []string `json:"user_ids"`
}

// NotificationRouteViewer is the account reading or saving a route.
// ScopeUserID is the user whose access scope restricts it ("" when
// unrestricted). Emails is true only with users.manage: account addresses are
// then shown and searchable; other editors see and search usernames only.
type NotificationRouteViewer struct {
	ScopeUserID string
	Emails      bool
}

// Validate checks the request shape. An empty selected list is valid here: a
// restricted editor may keep only the selected accounts outside its view. The
// store refuses a selection that would be stored empty.
func (r *NotificationRouteUpdate) Validate() error {
	if r.Mode != "inherit" && r.Mode != "selected" {
		return fmt.Errorf("mode must be inherit or selected")
	}
	if len(r.UserIDs) > MaxNotificationRouteRecipients {
		return fmt.Errorf("at most %d recipients", MaxNotificationRouteRecipients)
	}
	unique := map[string]bool{}
	for _, id := range r.UserIDs {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return fmt.Errorf("invalid recipient ID")
		}
		unique[parsed.String()] = true
	}
	r.UserIDs = make([]string, 0, len(unique))
	for id := range unique {
		r.UserIDs = append(r.UserIDs, id)
	}
	sort.Strings(r.UserIDs)
	if r.Mode == "inherit" && len(r.UserIDs) != 0 {
		return fmt.Errorf("inherit mode cannot select recipients")
	}
	return nil
}

// NotificationRouteRecipient is an account label. Email is empty, and omitted,
// for viewers without users.manage.
type NotificationRouteRecipient struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
}

// A selection is split per viewer. Recipients lists the accounts the viewer
// may see. HiddenCount counts eligible accounts outside its view: they still
// receive alerts, and a save by that viewer keeps them. UnavailableCount counts
// accounts that can no longer receive these alerts (disabled, no address or
// alerts.view, or no scope in the target): a save removes them.
type NotificationRouteView struct {
	Mode             string                       `json:"mode"`
	Version          int64                        `json:"version"`
	UserIDs          []string                     `json:"user_ids"`
	Recipients       []NotificationRouteRecipient `json:"recipients"`
	HiddenCount      int                          `json:"hidden_count"`
	UnavailableCount int                          `json:"unavailable_count"`
}

type EffectiveNotificationRouteView struct {
	Mode             string                       `json:"mode"`
	ScopeType        string                       `json:"scope_type,omitempty"`
	ScopeID          string                       `json:"scope_id,omitempty"`
	SourceName       string                       `json:"source_name,omitempty"`
	Version          int64                        `json:"version"`
	Recipients       []NotificationRouteRecipient `json:"recipients"`
	HiddenCount      int                          `json:"hidden_count"`
	UnavailableCount int                          `json:"unavailable_count"`
}

type NotificationRoutingView struct {
	Local     NotificationRouteView          `json:"local"`
	Effective EffectiveNotificationRouteView `json:"effective"`
}
