package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

// A task that runs on check failure (issue #350) has no targets of its own:
// it runs wherever one of its checks fails. Who may see and change it follows
// from those checks, as it would from a task's own targets: a restricted user
// sees it when one of its checks reaches a device in their scope, and changes
// it only when all of them do, directly.

// taskAccess reports whether the caller may see and may manage a task. For an
// on_check_failure task, each linked check is evaluated on its own so an
// unattached check ("Not in use") is never hidden by another check's targets.
func (s *Server) taskAccess(r *http.Request, t *models.Task) (visible, manageable bool, err error) {
	if t.ScheduleKind != models.ScheduleCheckFailure {
		return s.attachmentAccess(r, t.Attachments)
	}
	if s.scopeUserID(r) == "" {
		return true, true, nil
	}
	ids, byID, err := s.store.TaskTriggerAttachmentsByCheck(r.Context(), t.ID)
	if err != nil || len(ids) == 0 {
		return false, false, err
	}
	manageable = true
	for _, id := range ids {
		v, m, err := s.attachmentAccess(r, byID[id])
		if err != nil {
			return false, false, err
		}
		if v {
			visible = true
		}
		if !m {
			manageable = false
		}
	}
	return visible, manageable && visible, nil
}

// requireTaskAccess writes the refusal and returns false when the caller may
// not see (manage false) or may not manage (manage true) the task.
func (s *Server) requireTaskAccess(w http.ResponseWriter, r *http.Request, t *models.Task, manage bool) bool {
	visible, manageable, err := s.taskAccess(r, t)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !visible {
		writeErr(w, http.StatusNotFound, "not found")
		return false
	}
	if manage && !manageable {
		writeErr(w, http.StatusForbidden, "it applies outside your access scope or through a policy; only an unrestricted administrator may change it")
		return false
	}
	return true
}

// visibleTriggerCheckIDs limits a task's trigger check ids to those the caller
// may see, so a restricted user never learns check UUIDs from other tenants.
func (s *Server) visibleTriggerCheckIDs(r *http.Request, ids []string) ([]string, error) {
	if s.scopeUserID(r) == "" || len(ids) == 0 {
		return ids, nil
	}
	byID, err := s.store.CheckAttachmentsByID(r.Context(), ids)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		visible, _, err := s.attachmentAccess(r, byID[id])
		if err != nil {
			return nil, err
		}
		if visible {
			out = append(out, id)
		}
	}
	return out, nil
}

// requireTriggerChecks checks every check a task would run for: the caller
// may see checks, it exists, it runs on the device (a server rule does not,
// and a task linked to the job failure rule would start itself), the caller
// may change it, and it is not an unreviewed AI proposal.
func (s *Server) requireTriggerChecks(w http.ResponseWriter, r *http.Request, ids []string) bool {
	if !hasPermission(r, models.PermChecksView) {
		writeErr(w, http.StatusForbidden, "missing permission: "+models.PermChecksView)
		return false
	}
	for _, id := range ids {
		c, err := s.store.GetCheck(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusBadRequest, "check "+id+" does not exist")
			return false
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return false
		}
		if models.IsServerRule(c.Type) {
			writeErr(w, http.StatusBadRequest, "a task cannot run for the server rule \""+c.Name+"\"; it runs only for checks that run on the device")
			return false
		}
		visible, manageable, err := s.attachmentAccess(r, c.Attachments)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return false
		}
		if !visible {
			writeErr(w, http.StatusBadRequest, "check "+id+" does not exist")
			return false
		}
		if !manageable {
			writeErr(w, http.StatusForbidden, "the check \""+c.Name+"\" applies outside your access scope or through a policy; only an unrestricted administrator may run a task for it")
			return false
		}
		if c.ProposedBy != "" && c.ApprovedBy == "" {
			writeErr(w, http.StatusConflict, "the check \""+c.Name+"\" is a proposal awaiting review; approve it first")
			return false
		}
	}
	return true
}

// keepTriggerFields carries the trigger settings an update leaves out over
// from the task as it is, when it stays a task that runs on check failure.
func keepTriggerFields(body []byte, t, existing *models.Task) {
	if t.ScheduleKind != models.ScheduleCheckFailure || existing.ScheduleKind != models.ScheduleCheckFailure {
		return
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return
	}
	if _, ok := raw["trigger_check_ids"]; !ok {
		t.TriggerCheckIDs = existing.TriggerCheckIDs
	}
	if _, ok := raw["trigger_on_warning"]; !ok {
		t.TriggerOnWarning = existing.TriggerOnWarning
	}
	if _, ok := raw["trigger_cooldown_sec"]; !ok {
		t.TriggerCooldownSec = existing.TriggerCooldownSec
	}
	if _, ok := raw["trigger_max_runs"]; !ok {
		t.TriggerMaxRuns = existing.TriggerMaxRuns
	}
}
