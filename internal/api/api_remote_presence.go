package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
)

// remoteAccessInterval is how often live remote sessions are checked against
// the access they were opened with.
const remoteAccessInterval = 30 * time.Second

var (
	errRemotePermission = errors.New("remote permission was revoked")
	errRemoteScope      = errors.New("device is outside your current access scope")
)

// remoteAccess checks that an identity may have this kind of session on a
// device: when its viewer connects, and for as long as the session lasts.
func (s *Server) remoteAccess(ctx context.Context, identity authenticatedIdentity, provider, agentID string) error {
	permission := models.PermDevicesRemote
	switch provider {
	case "files":
		permission = models.PermDevicesFiles
	case "terminal":
		permission = models.PermDevicesTerminal
	}
	permissions, err := s.permissionsForRole(ctx, identity.role)
	if err != nil {
		return err
	}
	if !permissionSet(permissions)[permission] {
		return errRemotePermission
	}
	if identity.scopeUser == "" {
		return nil
	}
	allowed, err := s.store.AgentAllowedForUser(ctx, identity.scopeUser, agentID)
	if err == nil && !allowed {
		return errRemoteScope
	}
	return err
}

// viewerAccessEnded reports whether a viewer could no longer connect with the
// sign-in or API token it used. A database error is not an answer.
func (s *Server) viewerAccessEnded(ctx context.Context, v remote.Viewer) (bool, error) {
	if v.Login == "" {
		return false, nil
	}
	identity, err := s.authenticateHash(ctx, "/ws/remote", v.Login)
	if err == nil {
		err = s.remoteAccess(ctx, identity, v.Kind, v.AgentID)
	}
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, errRemotePermission) || errors.Is(err, errRemoteScope) {
		return true, nil
	}
	return false, err
}

// endRemoteWithoutAccess ends the live remote sessions whose viewer could no
// longer connect. Whatever signs someone out calls it; RunRemoteAccess covers
// the rest. Given logins, it looks only at the sessions opened with those.
func (s *Server) endRemoteWithoutAccess(logins ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), remoteAccessInterval/2)
	defer cancel()
	var ended []remote.Viewer
	var failed error
	for _, v := range s.presence.All() {
		if len(logins) > 0 && !slices.Contains(logins, v.Login) {
			continue
		}
		gone, err := s.viewerAccessEnded(ctx, v)
		if gone {
			ended = append(ended, v)
		}
		if err != nil {
			failed = err
		}
	}
	if failed != nil {
		log.Printf("remote access: could not check every live session, trying again within %s: %v", remoteAccessInterval, failed)
	}
	// All at once: a viewer that stopped reading takes a second to close, and
	// must not keep the others open meanwhile. Nor may checks that ran out of
	// time: the closes have their own.
	closing, done := context.WithTimeout(context.Background(), remoteAccessInterval/2)
	defer done()
	var wg sync.WaitGroup
	for _, v := range ended {
		s.presence.Remove(v.AgentID, v.SessionID)
		wg.Go(func() {
			s.relay.CloseSession(v.SessionID, remote.CloseAccessEnded, "access_ended")
			_ = s.store.SetRemoteSessionStatus(closing, v.SessionID, "ended")
			if v.Kind == "native" {
				s.sponsorLeft(v.AgentID, v.User)
			}
		})
	}
	wg.Wait()
}

// RunRemoteAccess ends the remote sessions whose access ended in a way nobody
// announced: a sign-in or token that expired, a permission taken from a role, a
// scope or a device that changed, an account the database disabled (migration
// 006), or a check that failed earlier.
func (s *Server) RunRemoteAccess(ctx context.Context) {
	ticker := time.NewTicker(remoteAccessInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.endRemoteWithoutAccess()
		}
	}
}

// listRemotePresence reports the live remote attachments, either for the whole
// fleet or for one device (?agent_id=...). The console polls it so a technician
// opening a machine can see that somebody else is already there.
//
// Sessions are never blocked on this basis — two operators on one endpoint is a
// legitimate hand-off. The failure this prevents is each of them thinking they
// are alone.
func (s *Server) listRemotePresence(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agent_id")
	if agentID == "" {
		agentID = chi.URLParam(r, "id")
	}
	viewers := s.presence.All()
	if agentID != "" {
		viewers = s.presence.ForAgent(agentID)
	}
	// A scoped user must not learn about devices outside their scope, so the
	// list is filtered the same way every other device-bearing response is.
	if scope := s.scopeUserID(r); scope != "" {
		allowed := viewers[:0]
		for _, v := range viewers {
			ok, err := s.store.AgentAllowedForUser(r.Context(), scope, v.AgentID)
			if err == nil && ok {
				allowed = append(allowed, v)
			}
		}
		viewers = allowed
	}
	// Resolved here rather than in the console: reading who is connected needs
	// only devices.view, and making the name depend on a second permission left
	// most operators staring at a raw user id.
	type namedViewer struct {
		remote.Viewer
		UserName string `json:"user_name"`
		// A guest someone let in: their name as they gave it, and the
		// technician supervising them, so nobody mistakes an outsider on the
		// screen for a colleague.
		Guest       bool   `json:"guest,omitempty"`
		SponsorName string `json:"sponsor_name,omitempty"`
	}
	named := make([]namedViewer, 0, len(viewers))
	names := map[string]string{}
	userName := func(id string) string {
		label, ok := names[id]
		if !ok {
			label = id
			if user, err := s.store.GetUserByID(r.Context(), id); err == nil && user != nil && user.Username != "" {
				label = user.Username
			} else if strings.HasPrefix(id, "ai:") {
				label = "AI assistant"
			}
			names[id] = label
		}
		return label
	}
	for _, v := range viewers {
		if shareID, ok := strings.CutPrefix(v.User, "guest:"); ok {
			nv := namedViewer{Viewer: v, UserName: "guest", Guest: true}
			if sh, err := s.store.GetRemoteShare(r.Context(), shareID); err == nil {
				nv.UserName = sh.GuestName
				nv.SponsorName = userName(sh.CreatedBy)
			}
			named = append(named, nv)
			continue
		}
		named = append(named, namedViewer{Viewer: v, UserName: userName(v.User)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"viewers": named})
}
