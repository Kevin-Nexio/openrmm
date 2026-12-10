package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestNotificationRoutingScopeAndPrivacyE2E(t *testing.T) {
	f := newBulkFixture(t)
	recipient := func(name string, scopes []models.UserScope) *models.User {
		t.Helper()
		u, err := f.st.CreateUserWithScopes(f.ctx, name, "hash", models.RoleTech, scopes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.st.UpdateUserEmail(f.ctx, u.ID, name+"@example.test"); err != nil {
			t.Fatal(err)
		}
		return u
	}
	own := recipient("own", []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteA1.ID}})
	sibling := recipient("sibling-private", []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteA2.ID}})
	outside := recipient("outside-private", []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteB.ID}})
	globalAdmin := recipient("global-admin-private", nil)
	parentClient := recipient("parent-client-private", []models.UserScope{{ScopeType: models.ScopeClient, ScopeID: f.siteA1.ClientID}})
	crossTenant := recipient("cross-tenant-private", []models.UserScope{
		{ScopeType: models.ScopeSite, ScopeID: f.siteA1.ID},
		{ScopeType: models.ScopeSite, ScopeID: f.siteB.ID},
	})
	clientPath := "/api/clients/" + f.siteA1.ClientID + "/notification-routing"
	sitePath := "/api/sites/" + f.siteA1.ID + "/notification-routing"
	body := map[string]any{"expected_version": 0, "mode": "selected", "user_ids": []string{own.ID, sibling.ID, globalAdmin.ID, parentClient.ID, crossTenant.ID}}
	if r := f.do(f.admin, http.MethodPut, clientPath, body); r.Code != 200 {
		t.Fatalf("client save=%d %s", r.Code, r.Body)
	}
	user, err := f.st.CreateUserWithScopes(f.ctx, "site-manager", "hash", models.RoleAdmin, []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteA1.ID}})
	if err != nil {
		t.Fatal(err)
	}
	token := auth.NewToken()
	if err = f.st.CreateSession(f.ctx, user.ID, auth.Hash(token), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A custom role holding clients.manage WITHOUT alerts.manage must be denied.
	if _, err = f.st.CreateRole(f.ctx, &models.Role{Key: "org_clerk", Name: "Org Clerk", Permissions: []string{models.PermClientsView, models.PermClientsManage}}); err != nil {
		t.Fatal(err)
	}
	clerk, err := f.st.CreateUserWithScopes(f.ctx, "org-clerk", "hash", "org_clerk", []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteA1.ID}})
	if err != nil {
		t.Fatal(err)
	}
	clerkToken := auth.NewToken()
	if err = f.st.CreateSession(f.ctx, clerk.ID, auth.Hash(clerkToken), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{sitePath, sitePath + "/recipients"} {
		r := f.do(token, http.MethodGet, path, nil)
		if r.Code != 200 {
			t.Fatalf("read %s=%d %s", path, r.Code, r.Body)
		}
		for _, hidden := range []*models.User{sibling, outside, globalAdmin, parentClient, crossTenant} {
			if strings.Contains(r.Body.String(), hidden.ID) || strings.Contains(r.Body.String(), hidden.Username) {
				t.Fatalf("private candidate %s leaked in %s: %s", hidden.Username, path, r.Body)
			}
		}
	}
	// The Site manager sees the inherited Client selection split: its own-Site
	// account, three accounts outside its view that still receive the alerts,
	// and the sibling-Site account that cannot receive them.
	var managerView models.NotificationRoutingView
	if r := f.do(token, http.MethodGet, sitePath, nil); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &managerView) != nil {
		t.Fatalf("manager view=%d %s", r.Code, r.Body)
	}
	if e := managerView.Effective; len(e.Recipients) != 1 || e.Recipients[0].ID != own.ID || e.HiddenCount != 3 || e.UnavailableCount != 1 {
		t.Fatalf("manager effective split=%+v", e)
	}
	// Addresses need users.manage: a routing editor without it sees and
	// searches usernames only, while an administrator sees the address.
	if _, err = f.st.CreateRole(f.ctx, &models.Role{Key: "route_editor", Name: "Route Editor", Permissions: []string{models.PermClientsView, models.PermClientsManage, models.PermAlertsView, models.PermAlertsManage}}); err != nil {
		t.Fatal(err)
	}
	editor, err := f.st.CreateUserWithScopes(f.ctx, "route-editor", "hash", "route_editor", []models.UserScope{{ScopeType: models.ScopeSite, ScopeID: f.siteA1.ID}})
	if err != nil {
		t.Fatal(err)
	}
	editorToken := auth.NewToken()
	if err = f.st.CreateSession(f.ctx, editor.ID, auth.Hash(editorToken), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r := f.do(editorToken, http.MethodGet, "/api/users", nil); r.Code != 403 {
		t.Fatalf("route editor listed users=%d", r.Code)
	}
	for _, path := range []string{sitePath, sitePath + "/recipients", sitePath + "/recipients?q=" + url.QueryEscape(own.Username)} {
		r := f.do(editorToken, http.MethodGet, path, nil)
		if r.Code != 200 || !strings.Contains(r.Body.String(), own.ID) || strings.Contains(r.Body.String(), "@example.test") || strings.Contains(r.Body.String(), `"email"`) {
			t.Fatalf("route editor read %s=%d %s", path, r.Code, r.Body)
		}
	}
	addressQuery := sitePath + "/recipients?q=" + url.QueryEscape(own.Username+"@example.test")
	if r := f.do(editorToken, http.MethodGet, addressQuery, nil); r.Code != 200 || strings.Contains(r.Body.String(), own.ID) {
		t.Fatalf("route editor probed an address=%d %s", r.Code, r.Body)
	}
	if r := f.do(f.admin, http.MethodGet, addressQuery, nil); r.Code != 200 || !strings.Contains(r.Body.String(), own.Username+"@example.test") {
		t.Fatalf("administrator address search=%d %s", r.Code, r.Body)
	}
	for _, test := range []struct{ token, path string }{
		{token, clientPath},
		{token, "/api/sites/" + f.siteB.ID + "/notification-routing"},
		{f.tech, sitePath},
		{clerkToken, sitePath},
		{clerkToken, sitePath + "/recipients"},
	} {
		if r := f.do(test.token, http.MethodGet, test.path, nil); r.Code != 403 {
			t.Fatalf("unauthorized read %s=%d %s", test.path, r.Code, r.Body)
		}
	}
	for _, forbiddenID := range []string{outside.ID, globalAdmin.ID, parentClient.ID, crossTenant.ID} {
		body["user_ids"] = []string{forbiddenID}
		if r := f.do(token, http.MethodPut, sitePath, body); r.Code != 400 {
			t.Fatalf("forbidden selection %s=%d %s", forbiddenID, r.Code, r.Body)
		}
	}
	// Uppercase hyphenated UUID path param must canonicalize to lowercase in audit_log.target.
	body["user_ids"] = []string{own.ID, own.ID}
	upperSitePath := "/api/sites/" + strings.ToUpper(f.siteA1.ID) + "/notification-routing"
	r := f.do(token, http.MethodPut, upperSitePath, body)
	if r.Code != 200 {
		t.Fatalf("site save=%d %s", r.Code, r.Body)
	}
	var got models.NotificationRoutingView
	if err = json.Unmarshal(r.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Local.UserIDs) != 1 || got.Local.Version != 1 {
		t.Fatalf("dedupe=%+v", got)
	}
	entries, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: "notification.routing.update", Target: f.siteA1.ID})
	if err != nil || len(entries) != 1 {
		t.Fatalf("canonical audit lookup failed: entries=%+v err=%v", entries, err)
	}
	if r = f.do(token, http.MethodPut, sitePath, body); r.Code != 409 {
		t.Fatalf("lost update accepted=%d %s", r.Code, r.Body)
	}
	body = map[string]any{"expected_version": 1, "mode": "inherit", "user_ids": []string{}}
	if r = f.do(token, http.MethodPut, sitePath, body); r.Code != 200 {
		t.Fatalf("inherit=%d %s", r.Code, r.Body)
	}
	// A restricted save keeps the selected accounts outside the editor's view.
	if r = f.do(f.admin, http.MethodPut, sitePath, map[string]any{"expected_version": 2, "mode": "selected", "user_ids": []string{own.ID, globalAdmin.ID}}); r.Code != 200 {
		t.Fatalf("administrator site save=%d %s", r.Code, r.Body)
	}
	managerView = models.NotificationRoutingView{}
	if r = f.do(token, http.MethodGet, sitePath, nil); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &managerView) != nil || len(managerView.Local.UserIDs) != 1 || managerView.Local.HiddenCount != 1 || managerView.Local.UnavailableCount != 0 {
		t.Fatalf("manager local split=%d %s", r.Code, r.Body)
	}
	if r = f.do(token, http.MethodPut, sitePath, map[string]any{"expected_version": 3, "mode": "selected", "user_ids": []string{}}); r.Code != 200 {
		t.Fatalf("manager hidden-only save=%d %s", r.Code, r.Body)
	}
	var adminView models.NotificationRoutingView
	if r = f.do(f.admin, http.MethodGet, sitePath, nil); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &adminView) != nil || len(adminView.Local.UserIDs) != 1 || adminView.Local.UserIDs[0] != globalAdmin.ID {
		t.Fatalf("hidden account dropped by restricted save=%d %s", r.Code, r.Body)
	}
	// An empty selection is never stored, and a selection is always explicit.
	for _, empty := range []map[string]any{{"expected_version": 4, "mode": "selected", "user_ids": []string{}}, {"expected_version": 4, "mode": "selected"}} {
		if r = f.do(f.admin, http.MethodPut, sitePath, empty); r.Code != 400 {
			t.Fatalf("empty selection %v=%d %s", empty, r.Code, r.Body)
		}
	}
	if r = f.do(token, http.MethodGet, sitePath+"/recipients?q="+url.QueryEscape(strings.Repeat("界", 200)), nil); r.Code != 200 {
		t.Fatalf("multibyte query rejected=%d %s", r.Code, r.Body)
	}
	if r = f.do(token, http.MethodGet, sitePath+"/recipients?q=foo%00bar", nil); r.Code != 400 {
		t.Fatalf("NUL query=%d %s", r.Code, r.Body)
	}
	for _, badID := range []string{"bad", "urn:uuid:" + f.siteA1.ID, "{" + f.siteA1.ID + "}", strings.ReplaceAll(f.siteA1.ID, "-", "")} {
		if r = f.do(f.admin, http.MethodGet, "/api/sites/"+url.PathEscape(badID)+"/notification-routing", nil); r.Code != 400 {
			t.Fatalf("non-canonical ID %q=%d %s", badID, r.Code, r.Body)
		}
	}
	req := httptest.NewRequest(http.MethodGet, sitePath, nil)
	res := httptest.NewRecorder()
	f.handler.ServeHTTP(res, req)
	if res.Code != 401 {
		t.Fatalf("unauthenticated=%d", res.Code)
	}
}

func TestNotificationRoutingStrictPayload(t *testing.T) {
	// No visible picks is valid input: a restricted editor may keep only the
	// accounts outside its view. The store refuses a selection stored empty.
	if update, _, err := decodeNotificationRouting(strings.NewReader(`{"expected_version":0,"mode":"selected","user_ids":[]}`)); err != nil || update.Mode != "selected" || len(update.UserIDs) != 0 {
		t.Fatalf("empty selected request = %+v %v", update, err)
	}
	for _, raw := range []string{`{}`, `{"expected_version":0,"mode":"silent"}`, `{"expected_version":0,"mode":"selected"}`, `{"expected_version":0,"expected_version":1,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit","scope_id":"injected"}`, `{"expected_version":null,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit","user_ids":null}`, `{"expected_version":-1,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit"} {}`, strings.Repeat(" ", 20001)} {
		if _, _, err := decodeNotificationRouting(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	if _, _, err := decodeNotificationRouting(failingReader{err: errors.New("internal reader detail")}); err == nil || strings.Contains(err.Error(), "internal reader detail") {
		t.Fatalf("io.ReadAll error leaked or accepted: %v", err)
	}
}

func TestNotificationRoutingCanonicalUUIDValidation(t *testing.T) {
	id := uuid.NewString()
	got, ok := parseCanonicalRoutingUUID(strings.ToUpper(id))
	if !ok || got != id {
		t.Fatalf("uppercase UUID = (%q, %v), want (%q, true)", got, ok, id)
	}
	for _, bad := range []string{"", "bad", "urn:uuid:" + id, "{" + id + "}", strings.ReplaceAll(id, "-", "")} {
		if _, ok := parseCanonicalRoutingUUID(bad); ok {
			t.Errorf("parseCanonicalRoutingUUID(%q) = true, want false", bad)
		}
	}
	// Verify the HTTP handler rejects non-canonical UUIDs before touching the store.
	srv := &Server{}
	for _, bad := range []string{"urn:uuid:" + id, "{" + id + "}", strings.ReplaceAll(id, "-", "")} {
		req := httptest.NewRequest(http.MethodGet, "/api/sites/"+url.PathEscape(bad)+"/notification-routing", nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", bad)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		srv.getNotificationRouting(models.ScopeSite).ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("non-canonical %q status = %d, want 400", bad, rec.Code)
		}
	}
}
