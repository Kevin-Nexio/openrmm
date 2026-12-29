package api

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
)

func dockerConfigFrame(enabled bool) []byte {
	data, _ := json.Marshal(protocol.DockerConfigMsg{Enabled: enabled})
	frame, _ := json.Marshal(protocol.Envelope{Type: protocol.MsgDockerConfig, Data: data})
	return frame
}

// sendDockerConfig asks an agent that has just connected to collect. An agent
// collects nothing until asked, so it is told only while monitoring is on.
//
// Reading the setting and acting on it is one step under dockerMu, here and
// below: a change of the setting is never overtaken by what it replaced.
func (s *Server) sendDockerConfig(ctx context.Context, agentID string) {
	s.dockerMu.RLock()
	defer s.dockerMu.RUnlock()
	enabled, err := s.store.DockerMonitoringEnabled(ctx)
	if err != nil {
		logAgentStoreError("docker setting", agentID, err)
		return
	}
	if enabled {
		s.hub.Send(agentID, dockerConfigFrame(true))
	}
}

// recordDockerSnapshot stores what an agent observed. While monitoring is off
// nothing is stored, and an agent that missed the notice is told again.
func (s *Server) recordDockerSnapshot(ctx context.Context, agentID string, ch chan []byte, snapshot protocol.DockerSnapshot) {
	s.dockerMu.RLock()
	defer s.dockerMu.RUnlock()
	enabled, err := s.store.DockerMonitoringEnabled(ctx)
	if err == nil && !enabled {
		s.hub.Send(agentID, dockerConfigFrame(false))
		return
	}
	if err == nil {
		err = s.store.RecordDockerSnapshot(ctx, agentID, snapshot)
	}
	if err != nil {
		logAgentStoreError("docker snapshot", agentID, err)
		return
	}
	s.hub.SetDockerSupport(agentID, ch, snapshot.Status != protocol.DockerUnsupported)
}

// applyDockerMonitoring makes every connected agent follow the saved setting.
// Turning it off also deletes what the agents had reported. The setting is saved
// by now, so this runs to its end even if the administrator's request does not.
func (s *Server) applyDockerMonitoring(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	s.dockerMu.Lock()
	defer s.dockerMu.Unlock()
	enabled, err := s.store.DockerMonitoringEnabled(ctx)
	if err != nil {
		return err
	}
	if !enabled {
		s.hub.ResetDockerSupport()
	}
	if missed := s.hub.Broadcast(dockerConfigFrame(enabled)); missed > 0 {
		log.Printf("config: devices.docker_monitoring=%t not delivered to %d busy agent(s); they follow it at their next connection", enabled, missed)
	}
	if enabled {
		return nil
	}
	return s.store.ClearDockerInventory(ctx)
}

func (s *Server) getDeviceDocker(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	data, err := s.store.DockerInventory(r.Context(), id)
	if err != nil {
		writeErr(w, httpStatusFor(err), "Unable to read Docker inventory.")
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) listDocker(w http.ResponseWriter, r *http.Request) {
	scope, ok := s.checkedReportFilter(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := store.DockerFilter{Query: strings.TrimSpace(q.Get("q")), State: q.Get("state"), Health: q.Get("health"), AgentID: q.Get("agent_id"), Limit: 100}
	if len(f.Query) > 256 || strings.ContainsFunc(f.Query, unicode.IsControl) {
		writeErr(w, http.StatusBadRequest, "query is too long")
		return
	}
	switch f.State {
	case "", "created", "running", "paused", "restarting", "removing", "exited", "dead":
	default:
		writeErr(w, http.StatusBadRequest, "invalid state")
		return
	}
	switch f.Health {
	case "", "none", "starting", "healthy", "unhealthy":
	default:
		writeErr(w, http.StatusBadRequest, "invalid health")
		return
	}
	for key, dest := range map[string]*int{"limit": &f.Limit, "offset": &f.Offset} {
		if q.Get(key) != "" {
			n, err := strconv.Atoi(q.Get(key))
			if err != nil {
				writeErr(w, http.StatusBadRequest, "invalid pagination")
				return
			}
			*dest = n
		}
	}
	if f.Limit < 1 || f.Limit > 200 || f.Offset < 0 || f.Offset > 1000000 {
		writeErr(w, http.StatusBadRequest, "invalid pagination")
		return
	}
	if f.AgentID != "" && !s.requireAgent(w, r, f.AgentID) {
		return
	}
	data, err := s.store.DockerFleet(r.Context(), scope, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Unable to read Docker inventory.")
		return
	}
	writeJSON(w, http.StatusOK, data)
}
