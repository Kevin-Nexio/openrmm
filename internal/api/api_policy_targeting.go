package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
)

// Policy targeting (docs/10, RFC #258): assignment filters, the global scope,
// exceptions, and a device's role.

// assignmentTarget is the body of a policy or patch policy assignment.
type assignmentTarget struct {
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
	OS        string `json:"os"`
	Role      string `json:"role"`
}

// requireAssignmentTarget validates an assignment's scope and filters for the
// caller. A global assignment reaches every device of the fleet, so only an
// unrestricted principal may make or remove one; any other scope must be one
// the caller wholly controls, as before.
func (s *Server) requireAssignmentTarget(w http.ResponseWriter, r *http.Request, in *assignmentTarget, allowed ...string) bool {
	in.ScopeType, in.ScopeID = strings.TrimSpace(in.ScopeType), strings.TrimSpace(in.ScopeID)
	in.OS, in.Role = strings.TrimSpace(in.OS), strings.TrimSpace(in.Role)
	if !models.ValidTargetFilter(in.OS, in.Role) {
		writeErr(w, http.StatusBadRequest, "os must be windows, macos or linux and role workstation or server (or empty for any)")
		return false
	}
	if in.ScopeType == models.ScopeGlobal {
		in.ScopeID = models.GlobalScopeID
		return s.requireUnrestricted(w, r, "assignments to every device")
	}
	if in.ScopeType == "" || in.ScopeID == "" {
		writeErr(w, http.StatusBadRequest, "scope_type and scope_id required")
		return false
	}
	if !oneOf(in.ScopeType, allowed...) {
		writeErr(w, http.StatusBadRequest, "invalid scope_type")
		return false
	}
	return s.requireScope(w, r, in.ScopeType, in.ScopeID)
}

// requireAssignmentScope authorizes removing an existing assignment.
func (s *Server) requireAssignmentScope(w http.ResponseWriter, r *http.Request, scopeType, scopeID string) bool {
	if scopeType == models.ScopeGlobal {
		return s.requireUnrestricted(w, r, "assignments to every device")
	}
	return s.requireScope(w, r, scopeType, scopeID)
}

func targetAuditDetail(name string, in assignmentTarget) []byte {
	b, _ := json.Marshal(map[string]string{"name": name, "scope_type": in.ScopeType, "scope_id": in.ScopeID, "os": in.OS, "role": in.Role})
	return b
}

// ---- exceptions ----

// listPolicyExclusions lists the clients, sites, departments and devices a
// policy leaves out. A restricted reader sees only those it may see.
func (s *Server) listPolicyExclusions(w http.ResponseWriter, r *http.Request) {
	s.listExclusions(w, r, false)
}

func (s *Server) listPatchPolicyExclusions(w http.ResponseWriter, r *http.Request) {
	s.listExclusions(w, r, true)
}

func (s *Server) listExclusions(w http.ResponseWriter, r *http.Request, patch bool) {
	id := chi.URLParam(r, "id")
	if !s.requirePolicyKind(w, r, patch, id, false) {
		return
	}
	out, err := s.store.ListExclusions(r.Context(), patch, id)
	if err == nil {
		out, err = s.visibleExclusions(r, out)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exclusions": out})
}

// visibleExclusions keeps, for a restricted reader, the exceptions it may see
// (store.ExceptionVisibleToUser). An unrestricted one sees all of them.
func (s *Server) visibleExclusions(r *http.Request, all []models.PolicyExclusion) ([]models.PolicyExclusion, error) {
	uid := s.scopeUserID(r)
	if uid == "" {
		return all, nil
	}
	visible := []models.PolicyExclusion{}
	for _, e := range all {
		ok, err := s.store.ExceptionVisibleToUser(r.Context(), uid, e.Scope())
		if err != nil {
			return nil, err
		}
		if ok {
			visible = append(visible, e)
		}
	}
	return visible, nil
}

// addPolicyExclusion leaves a client, site, department or device out of a
// policy, whichever assignment reaches it. Narrowing a policy is a policy
// change, so it takes the same permission and principal as assigning one.
func (s *Server) addPolicyExclusion(w http.ResponseWriter, r *http.Request) {
	s.addExclusion(w, r, false)
}

func (s *Server) removePolicyExclusion(w http.ResponseWriter, r *http.Request) {
	s.removeExclusion(w, r, false)
}

func (s *Server) addPatchPolicyExclusion(w http.ResponseWriter, r *http.Request) {
	s.addExclusion(w, r, true)
}

func (s *Server) removePatchPolicyExclusion(w http.ResponseWriter, r *http.Request) {
	s.removeExclusion(w, r, true)
}

// exclusionTarget is the body that adds an exception: a scope, or the
// agent_id form from when only a device could be left out. It embeds the
// assignment body to refuse a filter rather than ignore it: an exception with
// role "server" would otherwise leave out the whole site.
type exclusionTarget struct {
	AgentID string `json:"agent_id"`
	assignmentTarget
}

// scope validates the body's shape and returns what it leaves out.
func (in exclusionTarget) scope() (models.ScopeRef, error) {
	agentID := strings.TrimSpace(in.AgentID)
	ref := models.ScopeRef{ScopeType: strings.TrimSpace(in.ScopeType), ScopeID: strings.TrimSpace(in.ScopeID)}
	switch {
	case agentID != "" && (ref.ScopeType != "" || ref.ScopeID != ""):
		return ref, errors.New("send scope_type and scope_id, or agent_id, not both")
	case agentID != "":
		ref = models.DeviceScope(agentID)
	case ref.ScopeType == "" || ref.ScopeID == "":
		return ref, errors.New("scope_type and scope_id (or agent_id) required")
	}
	if in.OS != "" || in.Role != "" {
		return ref, errors.New("an exception leaves out everything in its scope: it takes no os or role")
	}
	if err := ref.ValidateException(); err != nil {
		return ref, err
	}
	id, err := uuid.Parse(ref.ScopeID)
	if err != nil {
		return ref, errors.New("invalid " + ref.ScopeType + " id")
	}
	ref.ScopeID = id.String()
	return ref, nil
}

func (s *Server) addExclusion(w http.ResponseWriter, r *http.Request, patch bool) {
	id := chi.URLParam(r, "id")
	if !s.requirePolicyKind(w, r, patch, id, true) {
		return
	}
	var in exclusionTarget
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "scope_type and scope_id (or agent_id) required")
		return
	}
	scope, err := in.scope()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.requireScope(w, r, scope.ScopeType, scope.ScopeID) {
		return
	}
	if err := s.store.AddExclusion(r.Context(), patch, id, scope, actorOf(r)); err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	s.auditExclusion(r, patch, "exclude", id, scope)
	s.listExclusions(w, r, patch)
}

// removeExclusion takes the scope from the route: {scopeType}/{scopeID}, or
// {agentID} alone, the form from when only a device could be left out.
func (s *Server) removeExclusion(w http.ResponseWriter, r *http.Request, patch bool) {
	id := chi.URLParam(r, "id")
	if !s.requirePolicyKind(w, r, patch, id, true) {
		return
	}
	scope, err := exclusionTarget{AgentID: chi.URLParam(r, "agentID"), assignmentTarget: assignmentTarget{
		ScopeType: chi.URLParam(r, "scopeType"), ScopeID: chi.URLParam(r, "scopeID"),
	}}.scope()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// An unrestricted principal needs no lookup: an exception that is there can
	// be removed whatever became of its scope.
	if s.scopeUserID(r) != "" && !s.requireScope(w, r, scope.ScopeType, scope.ScopeID) {
		return
	}
	removed, err := s.store.RemoveExclusion(r.Context(), patch, id, scope)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	if !removed {
		writeErr(w, http.StatusNotFound, "the policy has no such exception")
		return
	}
	s.auditExclusion(r, patch, "include", id, scope)
	s.listExclusions(w, r, patch)
}

// auditExclusion records an exception added ("exclude") or removed
// ("include"). The target is the policy; the detail names what was left out,
// so the entry still reads after it is deleted.
func (s *Server) auditExclusion(r *http.Request, patch bool, verb, policyID string, scope models.ScopeRef) {
	ctx := r.Context()
	detail := map[string]string{"scope_type": scope.ScopeType, "scope_id": scope.ScopeID}
	if scope.ScopeType == models.ScopeAgent {
		if a, err := s.store.GetAgent(ctx, scope.ScopeID); err == nil {
			detail["hostname"] = a.Hostname
		}
	} else if name, err := s.store.ScopeName(ctx, scope.ScopeType, scope.ScopeID); err == nil && name != "" {
		detail["name"] = name
	}
	action := "policy."
	if patch {
		action = "patch.policy."
		if p, err := s.store.GetPatchPolicy(ctx, policyID); err == nil {
			detail["policy"] = p.Name
		}
	} else if p, err := s.store.GetPolicy(ctx, policyID); err == nil {
		detail["policy"] = p.Name
	}
	b, _ := json.Marshal(detail)
	_ = s.store.AddAudit(ctx, actorOf(r), action+verb, policyID, b)
}

// requirePolicyKind applies requirePolicy or requirePatchPolicy.
func (s *Server) requirePolicyKind(w http.ResponseWriter, r *http.Request, patch bool, id string, manage bool) bool {
	if patch {
		return s.requirePatchPolicy(w, r, id, manage)
	}
	return s.requirePolicy(w, r, id, manage)
}

// ---- device role ----

// setDeviceRole sets or clears an administrator's correction of a device's
// role (workstation or server). Policies filtered by role follow it at once.
//
// The role decides which fleet-wide policies reach the device, so changing it
// is a policy decision as much as a device one: a principal confined to some
// clients could otherwise take its devices out of (or into) a policy an
// administrator aimed at servers — an exception it may not make. It takes an
// unrestricted principal, as global assignments and exceptions do.
func (s *Server) setDeviceRole(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireUnrestricted(w, r, "device roles") || !s.requireAgent(w, r, id) {
		return
	}
	var in struct {
		Role *string `json:"role"`
	}
	if err := decode(r, &in); err != nil || in.Role == nil {
		writeErr(w, http.StatusBadRequest, `role required: "workstation", "server", or "" to follow detection`)
		return
	}
	role := strings.TrimSpace(*in.Role)
	if !models.ValidTargetFilter("", role) {
		writeErr(w, http.StatusBadRequest, `role must be "workstation", "server", or "" to follow detection`)
		return
	}
	out, err := s.store.SetAgentRoleOverride(r.Context(), id, role)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	detail, _ := json.Marshal(map[string]string{"hostname": out.Hostname, "role_override": role, "role": out.Role})
	_ = s.store.AddAudit(r.Context(), actorOf(r), "device.role", id, detail)
	writeJSON(w, http.StatusOK, out)
}
