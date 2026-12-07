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
	for _, raw := range []string{`{}`, `{"expected_version":0,"mode":"silent"}`, `{"expected_version":0,"mode":"selected","user_ids":[]}`, `{"expected_version":0,"expected_version":1,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit","scope_id":"injected"}`, `{"expected_version":null,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit","user_ids":null}`, `{"expected_version":-1,"mode":"inherit"}`, `{"expected_version":0,"mode":"inherit"} {}`, strings.Repeat(" ", 20001)} {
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
