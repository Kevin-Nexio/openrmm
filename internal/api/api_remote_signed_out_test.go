package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/remote"
)

// A remote session lasts no longer than the access it was opened with: whatever
// takes that access away ends the session too.
func TestRemoteSessionEndsWithTheAccessThatOpenedIt(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	st := newTestStore(t, url)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Migrate(ctx))
	h := hub.New()
	srv := New(&config.Config{APIRateLimit: 10000}, st, h, nil, remote.NewManager(st, h, "", "", "", false, false), remote.NewRelay(), nil, nil, nil)
	ts := httptest.NewServer(srv.Router())
	defer ts.Close()

	const password = "Correct-horse-battery-1"
	passwordHash, err := auth.HashPassword(password)
	must(err)
	newUser := func() *models.User {
		t.Helper()
		u, err := st.CreateUser(ctx, "remote-"+uuid.NewString(), passwordHash, models.RoleAdmin)
		must(err)
		return u
	}
	signIn := func(u *models.User) string {
		t.Helper()
		token := auth.NewToken()
		must(st.CreateSession(ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)))
		return token
	}
	apiToken := func(u *models.User) (id, token string) {
		t.Helper()
		token = auth.NewToken()
		id, err := st.CreateAPIToken(ctx, auth.Hash(token), "remote", models.RoleAdmin, &u.ID, nil)
		must(err)
		return id, token
	}
	call := func(token, method, path, body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
		must(err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		must(err)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s = %d", method, path, resp.StatusCode)
		}
	}

	type session struct {
		id            string
		viewer, agent *websocket.Conn
	}
	client, err := st.CreateClient(ctx, "Remote "+uuid.NewString())
	must(err)
	site, err := st.CreateSite(ctx, client.ID, "Main")
	must(err)
	department, err := st.CreateGroup(ctx, "Finance", &site.ID)
	must(err)
	// connect opens both ends of a session on a device of its own.
	connect := func(u *models.User, token, provider string) session {
		t.Helper()
		device, err := st.CreateAgent(ctx, "host-"+uuid.NewString(), "linux", "amd64", "1.0.0", "tok-"+uuid.NewString(), &site.ID, &department.ID)
		must(err)
		rs := &models.RemoteSession{
			AgentID: device.ID, Provider: provider, Status: "pending", Token: uuid.NewString(), CreatedBy: u.ID,
			ExpiresAt: time.Now().Add(time.Minute), ViewerTicket: uuid.NewString(), AgentTicket: uuid.NewString(),
		}
		must(st.CreateRemoteSession(ctx, rs))
		relay := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/remote?session=" + rs.ID + "&role="
		dialer := websocket.Dialer{Subprotocols: []string{relaySubprotocol, "rmm-ticket." + rs.ViewerTicket, "rmm-auth." + token}}
		viewer, _, err := dialer.Dial(relay+"viewer", http.Header{"Origin": []string{ts.URL}})
		must(err)
		t.Cleanup(func() { _ = viewer.Close() })
		agent, _, err := websocket.DefaultDialer.Dial(relay+"agent", http.Header{"Authorization": []string{"Remote-Agent " + rs.AgentTicket}})
		must(err)
		t.Cleanup(func() { _ = agent.Close() })
		return session{rs.ID, viewer, agent}
	}
	works := func(name string, s session) {
		t.Helper()
		must(s.agent.WriteMessage(websocket.TextMessage, []byte("still here")))
		_ = s.viewer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, got, err := s.viewer.ReadMessage(); err != nil || string(got) != "still here" {
			t.Fatalf("%s: the session does not work: %q %v", name, got, err)
		}
	}
	ended := func(name string, s session) {
		t.Helper()
		_ = s.viewer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := s.viewer.ReadMessage(); !websocket.IsCloseError(err, remote.CloseAccessEnded) {
			t.Fatalf("%s: the viewer got %v, want close code %d", name, err, remote.CloseAccessEnded)
		}
		_ = s.agent.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := s.agent.ReadMessage(); err == nil || os.IsTimeout(err) {
			t.Fatalf("%s: the device's end is still open: %v", name, err)
		}
		if rs, err := st.GetRemoteSessionForAuthorization(ctx, s.id); err != nil || rs.Status != "ended" {
			t.Fatalf("%s: stored session = %+v %v, want ended", name, rs, err)
		}
	}

	admin := newUser()
	adminToken := signIn(admin)
	bystander := connect(admin, adminToken, "native")

	for _, tc := range []struct {
		name   string
		revoke func(u *models.User, token string)
	}{
		{"sign out", func(_ *models.User, token string) { call(token, "POST", "/api/auth/logout", "") }},
		{"account disabled", func(u *models.User, _ string) { call(adminToken, "POST", "/api/users/"+u.ID+"/disable", "") }},
		{"account deleted", func(u *models.User, _ string) { call(adminToken, "DELETE", "/api/users/"+u.ID, "") }},
		{"single sign-on required", func(u *models.User, _ string) {
			call(adminToken, "PUT", "/api/users/"+u.ID+"/sso", `{"required":true}`)
		}},
		{"password reset", func(u *models.User, _ string) {
			reset := auth.NewToken()
			must(st.CreatePasswordReset(ctx, u.ID, auth.Hash(reset), time.Now().Add(time.Hour)))
			call("", "POST", "/api/auth/password-reset/confirm", `{"token":"`+reset+`","password":"Another-horse-battery-2"}`)
		}},
	} {
		u := newUser()
		token := signIn(u)
		var open []session
		for _, provider := range []string{"native", "terminal", "files"} {
			s := connect(u, token, provider)
			works(tc.name+"/"+provider, s)
			open = append(open, s)
		}
		tc.revoke(u, token)
		for _, s := range open {
			ended(tc.name, s)
		}
		works(tc.name+": someone else's session", bystander)
	}

	// What nobody announces is found by the check that runs every 30 seconds:
	// it repeats, for each viewer, what let it connect.
	scopedTo := func(group string) []models.UserScope {
		return []models.UserScope{{ScopeType: models.ScopeGroup, ScopeID: group}}
	}
	elsewhereToo, err := st.CreateGroup(ctx, "Sales", &site.ID)
	must(err)
	for _, tc := range []struct {
		name string
		lose func(u *models.User)
	}{
		{"role without the terminal", func(u *models.User) {
			_, err := st.UpdateUserRole(ctx, u.ID, models.RoleReadOnly)
			must(err)
		}},
		{"device outside the scope", func(u *models.User) { must(st.ReplaceUserScopes(ctx, u.ID, scopedTo(elsewhereToo.ID))) }},
		// The database disables an account left with nothing to see. Last: the
		// devices have no department after it.
		{"department deleted", func(*models.User) { call(adminToken, "DELETE", "/api/groups/"+department.ID, "") }},
	} {
		u := newUser()
		must(st.ReplaceUserScopes(ctx, u.ID, scopedTo(department.ID)))
		s := connect(u, signIn(u), "terminal")
		srv.endRemoteWithoutAccess()
		works(tc.name+": before", s)
		tc.lose(u)
		srv.endRemoteWithoutAccess()
		ended(tc.name, s)
		works(tc.name+": someone else's session", bystander)
	}
	department, err = st.CreateGroup(ctx, "Finance", &site.ID)
	must(err)

	// Viewers that stopped reading take a second each to close. They must not
	// keep the next one open, nor the sign-out waiting for all of them in turn.
	stalled := newUser()
	stalledToken := signIn(stalled)
	for range 4 {
		s := connect(stalled, stalledToken, "terminal")
		for frame := make([]byte, 1<<20); ; {
			_ = s.agent.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			if s.agent.WriteMessage(websocket.BinaryMessage, frame) != nil {
				break // every buffer up to the viewer is full
			}
		}
	}
	reading := connect(stalled, stalledToken, "terminal")
	began := time.Now()
	call(stalledToken, "POST", "/api/auth/logout", "")
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("signing out took %s with 4 viewers that do not read", took)
	}
	ended("beside viewers that do not read", reading)

	// Only what stopped working ends: the other sign-ins and tokens of the same
	// person go on.
	u := newUser()
	here, elsewhere := signIn(u), signIn(u)
	tokenID, token := apiToken(u)
	mine, theirs, automated := connect(u, here, "native"), connect(u, elsewhere, "native"), connect(u, token, "native")
	call(here, "POST", "/api/me/password", `{"current_password":"`+password+`","new_password":"Another-horse-battery-2"}`)
	ended("password changed", theirs)
	works("the sign-in that changed the password", mine)
	works("an API token after a password change", automated)
	call(adminToken, "DELETE", "/api/api-tokens/"+tokenID, "")
	ended("API token revoked", automated)
	works("a sign-in after a token was revoked", mine)

	// Signing out frees the device at once for the next sign-in.
	call(here, "POST", "/api/auth/logout", "")
	ended("sign out", mine)
	if live := srv.presence.All(); len(live) != 1 {
		t.Fatalf("still attached: %+v, want only the bystander", live)
	}

	// The check a viewer passes right after it connects.
	accessEnded := func(v remote.Viewer) bool {
		t.Helper()
		gone, err := srv.viewerAccessEnded(ctx, v)
		must(err)
		return gone
	}
	login := auth.Hash(signIn(u))
	if accessEnded(remote.Viewer{Login: login, Kind: "native"}) {
		t.Fatal("a working sign-in was taken for an ended one")
	}
	if accessEnded(remote.Viewer{}) {
		t.Fatal("a guest, or the bootstrap token, was taken for an ended sign-in")
	}
	must(st.DeleteSession(ctx, login))
	if !accessEnded(remote.Viewer{Login: login, Kind: "native"}) {
		t.Fatal("an ended sign-in still counts as working")
	}
	// A database that cannot answer ends nobody's session.
	stopped, stop := context.WithCancel(ctx)
	stop()
	if gone, err := srv.viewerAccessEnded(stopped, remote.Viewer{Login: login}); gone || err == nil {
		t.Fatalf("a failed query was taken for an answer: %v %v", gone, err)
	}
}
