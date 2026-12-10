package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

func parseCanonicalRoutingUUID(raw string) (string, bool) {
	parsed, err := uuid.Parse(raw)
	if err != nil || parsed.String() != strings.ToLower(raw) {
		return "", false
	}
	return parsed.String(), true
}

func (s *Server) requireRoutingScope(w http.ResponseWriter, r *http.Request, scope string) (string, bool) {
	id, ok := parseCanonicalRoutingUUID(chi.URLParam(r, "id"))
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid scope ID")
		return "", false
	}
	return id, s.requireScope(w, r, scope, id)
}

// routeViewer describes the caller to the routing store. Routing needs
// clients.manage + alerts.manage; account e-mail addresses also need
// users.manage, the permission that lists users with their addresses.
func (s *Server) routeViewer(r *http.Request) models.NotificationRouteViewer {
	return models.NotificationRouteViewer{ScopeUserID: s.scopeUserID(r), Emails: hasPermission(r, models.PermUsersManage)}
}

func (s *Server) getNotificationRouting(scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.requireRoutingScope(w, r, scope)
		if !ok {
			return
		}
		result, err := s.store.GetNotificationRouting(r.Context(), scope, id, s.routeViewer(r))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusNotFound, "scope not found")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}

func (s *Server) notificationRouteRecipientOptions(scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.requireRoutingScope(w, r, scope)
		if !ok {
			return
		}
		query := r.URL.Query().Get("q")
		if !utf8.ValidString(query) || strings.ContainsRune(query, 0) || utf8.RuneCountInString(query) > 200 {
			writeErr(w, http.StatusBadRequest, "invalid recipient search")
			return
		}
		users, more, err := s.store.NotificationRouteRecipientOptions(r.Context(), scope, id, s.routeViewer(r), query)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusNotFound, "scope not found")
				return
			}
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"recipients": users, "has_more": more})
	}
}

func decodeNotificationRouting(r io.Reader) (models.NotificationRouteUpdate, int64, error) {
	var in struct {
		models.NotificationRouteUpdate
		ExpectedVersion *int64 `json:"expected_version"`
	}
	bad := errors.New("invalid notification routing request")
	raw, err := io.ReadAll(io.LimitReader(r, 20001))
	if err != nil {
		return in.NotificationRouteUpdate, 0, bad
	}
	if len(raw) > 20000 || !utf8.Valid(raw) {
		return in.NotificationRouteUpdate, 0, bad
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return in.NotificationRouteUpdate, 0, bad
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return in.NotificationRouteUpdate, 0, bad
		}
		key, ok := token.(string)
		if !ok || seen[key] || (key != "mode" && key != "user_ids" && key != "expected_version") {
			return in.NotificationRouteUpdate, 0, bad
		}
		seen[key] = true
		var value json.RawMessage
		if err = d.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return in.NotificationRouteUpdate, 0, bad
		}
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&in); err != nil {
		return in.NotificationRouteUpdate, 0, bad
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return in.NotificationRouteUpdate, 0, bad
	}
	if in.ExpectedVersion == nil || *in.ExpectedVersion < 0 {
		return in.NotificationRouteUpdate, 0, bad
	}
	// A selection is always explicit, even when it lists no visible account.
	if in.Mode == "selected" && !seen["user_ids"] {
		return in.NotificationRouteUpdate, 0, bad
	}
	if err = in.Validate(); err != nil {
		return in.NotificationRouteUpdate, 0, err
	}
	return in.NotificationRouteUpdate, *in.ExpectedVersion, nil
}

func (s *Server) putNotificationRouting(scope string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.requireRoutingScope(w, r, scope)
		if !ok {
			return
		}
		update, version, err := decodeNotificationRouting(r.Body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		result, err := s.store.UpdateNotificationRouting(r.Context(), scope, id, s.routeViewer(r), actorOf(r), version, update)
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, http.StatusConflict, "notification routing changed; reload before saving")
			return
		}
		if errors.Is(err, store.ErrNotificationRecipients) {
			writeErr(w, http.StatusBadRequest, "some recipients are unavailable for this scope")
			return
		}
		if errors.Is(err, store.ErrNotificationRouteEmpty) || errors.Is(err, store.ErrNotificationRouteTooLarge) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "scope not found")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	}
}
