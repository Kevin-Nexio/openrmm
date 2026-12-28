package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/patches"
	"github.com/p1ngu/rmm/internal/store"
)

// ---- per-device (scope-checked via requireAgent) ----

func (s *Server) listDevicePatches(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	ps, err := s.store.ListAgentPatches(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	state, err := s.store.GetPatchScanState(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "unable to read scan state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"patches": ps, "scan_state": state})
}

func (s *Server) scanDevicePatches(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	var in struct {
		RefreshMetadata bool `json:"refresh_metadata"`
	}
	if err := decode(r, &in); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid scan options")
		return
	}
	requestID, err := s.patches.DispatchScan(r.Context(), id, in.RefreshMetadata)
	if err != nil {
		if errors.Is(err, store.ErrPatchScanBusy) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "patch scan already pending", "dispatched": 0, "busy": 1, "offline": 0})
			return
		}
		if errors.Is(err, patches.ErrOffline) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "device is offline", "code": "device_offline", "dispatched": 0, "busy": 0, "offline": 1})
			return
		}
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.scan", id, s.patchScanAuditDetail(r, id, in.RefreshMetadata))
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "scanning", "request_id": requestID, "dispatched": 1, "busy": 0, "offline": 0})
}

// patchScanAuditDetail names the device, as deviceAuditLabel does, and records
// whether the scan refreshes the package catalog: that runs apt-get update as
// root on the endpoint, so the audit log says who asked for it.
func (s *Server) patchScanAuditDetail(r *http.Request, agentID string, refresh bool) []byte {
	detail := map[string]any{"refresh_metadata": refresh}
	if a, err := s.store.GetAgent(r.Context(), agentID); err == nil && a != nil {
		detail["hostname"] = a.Hostname
	}
	b, _ := json.Marshal(detail)
	return b
}

func (s *Server) installDevicePatches(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	var in struct {
		Identifiers []string `json:"identifiers"`
	}
	_ = decode(r, &in)
	if err := s.patches.DispatchInstall(r.Context(), id, in.Identifiers); err != nil {
		if errors.Is(err, patches.ErrOffline) {
			writeErr(w, http.StatusServiceUnavailable, "device is offline")
			return
		}
		if errors.Is(err, patches.ErrNoApproved) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.install", id, s.deviceAuditLabel(r, id))
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "installing"})
}

func (s *Server) rebootDevice(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requireAgent(w, r, id) {
		return
	}
	var in struct {
		Force bool `json:"force"`
	}
	if err := decode(r, &in); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	live, err := s.hasLiveNativeRemoteSession(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if live && !in.Force {
		writeErr(w, http.StatusConflict, "an active remote session is using this device; end it first or retry with force=true")
		return
	}
	if err := s.patches.DispatchReboot(r.Context(), id, 60); err != nil {
		if errors.Is(err, patches.ErrRebootRequested) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		if errors.Is(err, patches.ErrOffline) {
			writeCodedErr(w, http.StatusServiceUnavailable, "device_offline", "device is offline")
			return
		}
		if errors.Is(err, hub.ErrQueueFull) {
			writeCodedErr(w, http.StatusServiceUnavailable, "device_busy", "device command queue is full; try again shortly")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	detail := s.deviceAuditLabel(r, id)
	if in.Force {
		meta := map[string]any{"force": true, "interrupted_remote_session": live}
		if len(detail) > 0 {
			var existing map[string]any
			if json.Unmarshal(detail, &existing) == nil {
				for k, v := range existing {
					meta[k] = v
				}
			}
		}
		detail, _ = json.Marshal(meta)
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "reboot", id, detail)
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "requested"})
}

// ---- catalog + approval ----

func (s *Server) listPatchCatalog(w http.ResponseWriter, r *http.Request) {
	f, ok := s.checkedReportFilter(w, r)
	if !ok {
		return
	}
	// ?approval=pending|approved|declined lists the patches with at least one
	// device in that state; without it, everything.
	approval := r.URL.Query().Get("approval")
	if !store.ValidPatchApprovalFilter(approval) {
		writeErr(w, http.StatusBadRequest, "approval must be pending, approved or declined")
		return
	}
	rows, err := s.store.PatchCatalog(r.Context(), f, approval)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"patches": rows})
}

// decidesForFleet reports whether the caller may approve or decline a patch for
// the whole fleet. A restricted principal decides within its own scopes.
func (s *Server) decidesForFleet(r *http.Request) bool { return s.scopeUserID(r) == "" }

// requirePatch writes the error and returns false when the caller cannot see
// the patch.
func (s *Server) requirePatch(w http.ResponseWriter, r *http.Request, patchID string) bool {
	visible, err := s.store.PatchAllowedForUser(r.Context(), s.scopeUserID(r), patchID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !visible {
		writeErr(w, http.StatusForbidden, "patch is outside your access scope")
	}
	return visible
}

// listPatchDevices lists the in-scope devices that have a patch, with the
// client and site of each, so the console can show whom a decision reaches.
func (s *Server) listPatchDevices(w http.ResponseWriter, r *http.Request) {
	patchID := chi.URLParam(r, "id")
	if !s.requirePatch(w, r, patchID) {
		return
	}
	rows, err := s.store.PatchDevices(r.Context(), s.scopeUserID(r), patchID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	decisions, err := s.store.PatchDecisions(r.Context(), s.scopeUserID(r), patchID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": rows, "decisions": decisions, "decide_fleet": s.decidesForFleet(r)})
}

// patchDecisionBody is the body of an approval or decline.
type patchDecisionBody struct {
	ScopeType string `json:"scope_type"` // ""=global | client|site|group|agent
	ScopeID   string `json:"scope_id"`
	Decision  string `json:"decision"` // approve|decline
	// ConfirmFleet is required to approve a version of the operating system
	// for the whole fleet.
	ConfirmFleet bool `json:"confirm_fleet"`
	// ExceptAgentIDs are devices inside the scope where an approval declines
	// the patch instead.
	ExceptAgentIDs []string `json:"except_agent_ids"`
}

func (s *Server) approvePatch(w http.ResponseWriter, r *http.Request) {
	patchID := chi.URLParam(r, "id")
	if !s.requirePatch(w, r, patchID) {
		return
	}
	var in patchDecisionBody
	if err := decode(r, &in); err != nil {
		// Never act on the part that was read: an approval whose
		// except_agent_ids is malformed would reach the devices left out.
		writeErr(w, http.StatusBadRequest, "invalid patch decision")
		return
	}
	switch in.Decision {
	case "":
		in.Decision = "approve"
	case "approve", "decline":
	default:
		writeErr(w, http.StatusBadRequest, "decision must be approve or decline")
		return
	}
	switch in.ScopeType {
	case "", models.ScopeClient, models.ScopeSite, models.ScopeGroup, models.ScopeAgent:
	default:
		writeErr(w, http.StatusBadRequest, "invalid scope_type")
		return
	}
	// A restricted principal may not approve fleet-wide.
	if in.ScopeType == "" && !s.decidesForFleet(r) {
		writeErr(w, http.StatusForbidden, "scoped users must approve within a client/site/device")
		return
	}
	if in.ScopeType != "" {
		if in.ScopeID == "" {
			writeErr(w, http.StatusBadRequest, "scope_id is required")
			return
		}
		if !s.requireScope(w, r, in.ScopeType, in.ScopeID) {
			return
		}
	} else if in.ScopeID != "" {
		writeErr(w, http.StatusBadRequest, "scope_id requires scope_type")
		return
	}
	// A console page opened before the server was updated still approves with
	// one click, without asking whom a new version of the system is for.
	if in.Decision == "approve" && in.ScopeType == "" && !in.ConfirmFleet {
		osVersion, err := s.store.PatchInstallsOSVersion(r.Context(), patchID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if osVersion {
			writeCodedErr(w, http.StatusConflict, "fleet_confirmation_required",
				"this update installs a version of the operating system: reload the page to choose which devices it is for, or send confirm_fleet to approve it for every device")
			return
		}
	}
	if msg := checkPatchExceptions(in.Decision, in.ScopeType, in.ExceptAgentIDs); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	changed, err := s.store.SetApprovalExcept(r.Context(), patchID, in.ScopeType, in.ScopeID, in.Decision, "manual", actorOf(r), in.ExceptAgentIDs)
	if errors.Is(err, store.ErrPatchExceptionScope) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch."+in.Decision, patchID, s.patchDecisionAuditDetail(r, in.ScopeType, in.ScopeID, changed, in.ExceptAgentIDs))
	// devices is how many changed state now; devices that report the patch
	// later take the decision when they do.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "devices": changed})
}

// maxPatchExceptions bounds the devices one approval can leave out: each is a
// decision of its own, and all of them are named in the audit log.
const maxPatchExceptions = 500

// checkPatchExceptions returns why an approval cannot leave these devices out,
// or "" when it can.
func checkPatchExceptions(decision, scopeType string, except []string) string {
	switch {
	case len(except) == 0:
		return ""
	case decision != "approve" || scopeType == models.ScopeAgent:
		return "except_agent_ids is only for approving a patch for more than one device"
	case len(except) > maxPatchExceptions:
		return fmt.Sprintf("except_agent_ids can list at most %d devices", maxPatchExceptions)
	}
	for _, id := range except {
		if _, err := uuid.Parse(id); err != nil {
			return "except_agent_ids must be device ids"
		}
	}
	return ""
}

// patchDecisionAuditDetail records whom an approval or decline was for, by name,
// how many devices it changed, and the devices an approval left out.
func (s *Server) patchDecisionAuditDetail(r *http.Request, scopeType, scopeID string, changed int, except []string) []byte {
	detail := map[string]any{"scope": scopeType, "devices": changed}
	if len(except) > 0 {
		names := make([]string, 0, len(except))
		for _, id := range except {
			if a, err := s.store.GetAgent(r.Context(), id); err == nil && a != nil {
				names = append(names, a.Hostname)
			}
		}
		detail["declined_on"] = names
	}
	switch scopeType {
	case "":
		detail["scope"] = "global"
	case models.ScopeAgent:
		if a, err := s.store.GetAgent(r.Context(), scopeID); err == nil && a != nil {
			detail["name"] = a.Hostname
		}
	default:
		if name, err := s.store.ScopeName(r.Context(), scopeType, scopeID); err == nil {
			detail["name"] = name
		}
	}
	b, _ := json.Marshal(detail)
	return b
}

func (s *Server) reportCompliance(w http.ResponseWriter, r *http.Request) {
	f, ok := s.checkedReportFilter(w, r)
	if !ok {
		return
	}
	rows, err := s.store.ComplianceReport(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": rows})
}

// ---- patch policies (admin) ----

func (s *Server) listPatchPolicies(w http.ResponseWriter, r *http.Request) {
	p, errMsg := parseListQuery(r, 0)
	if errMsg != "" {
		writeErr(w, http.StatusBadRequest, errMsg)
		return
	}
	pols, err := s.store.ListPatchPolicies(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if uid := s.scopeUserID(r); uid != "" {
		filtered := pols[:0]
		for _, policy := range pols {
			ok, err := s.store.PatchPolicyAllowedForUser(r.Context(), uid, policy.ID)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			if ok {
				filtered = append(filtered, policy)
			}
		}
		pols = filtered
	}
	if p.Q != "" {
		matched := pols[:0]
		for _, pol := range pols {
			if anyContainsFold(p.Q, pol.Name, pol.Reboot, pol.Timezone, pol.ProposedBy, strings.Join(pol.AutoApprove, " "), strings.Join(pol.Exclusions, " ")) {
				matched = append(matched, pol)
			}
		}
		pols = matched
	}
	pols, total := slicePage(pols, p.Limit, p.Offset)
	resp := map[string]any{"policies": pols, "total": total}
	if p.HasPagination {
		resp["limit"] = p.Limit
		resp["offset"] = p.Offset
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) requirePatchPolicy(w http.ResponseWriter, r *http.Request, policyID string, manage bool) bool {
	uid := s.scopeUserID(r)
	if manage && uid != "" {
		writeErr(w, http.StatusForbidden, "restricted principals cannot mutate global patch policies")
		return false
	}
	if uid == "" {
		ok, err := s.store.PatchPolicyExists(r.Context(), policyID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return false
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "patch policy not found")
			return false
		}
		return true
	}
	var ok bool
	var err error
	if manage {
		ok, err = s.store.PatchPolicyManageAllowedForUser(r.Context(), uid, policyID)
	} else {
		ok, err = s.store.PatchPolicyAllowedForUser(r.Context(), uid, policyID)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "patch policy is outside your access scope")
		return false
	}
	return true
}

func (s *Server) createPatchPolicy(w http.ResponseWriter, r *http.Request) {
	if s.scopeUserID(r) != "" {
		writeErr(w, http.StatusForbidden, "scoped users cannot create global patch policy definitions")
		return
	}
	var p models.PatchPolicy
	if err := decode(r, &p); err != nil || p.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	// Provenance is the server's to record, never the client's to claim.
	p.ProposedBy, p.ApprovedBy = "", ""
	tz, err := models.NormalizeTimezone(p.Timezone)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Timezone = tz
	if err := models.ValidatePatchPolicy(&p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.store.CreatePatchPolicy(r.Context(), &p)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.create", out.ID, nil)
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) updatePatchPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, id, true) {
		return
	}
	var p models.PatchPolicy
	if err := decode(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	p.ID = id
	tz, err := models.NormalizeTimezone(p.Timezone)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Timezone = tz
	if err := models.ValidatePatchPolicy(&p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, err := s.store.GetPatchPolicy(r.Context(), id)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	// An AI proposal is switched on only through its review, so the person
	// sees the scopes and settings the click puts into effect.
	if existing.Pending && p.Enabled {
		writeErr(w, http.StatusConflict, "this patch policy is an AI proposal: review and activate it to switch it on")
		return
	}
	if err := s.store.UpdatePatchPolicy(r.Context(), &p); err != nil {
		if store.IsProposalUnreviewed(err) {
			writeErr(w, http.StatusConflict, "this patch policy is an AI proposal: review and activate it to switch it on")
			return
		}
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.update", p.ID, nil)
	updated, err := s.store.GetPatchPolicy(r.Context(), id)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

// reviewPatchPolicy returns a patch policy's settings and scopes, sealed with
// the fingerprint its activation must send back.
func (s *Server) reviewPatchPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, id, false) {
		return
	}
	review, err := s.store.PatchPolicyReview(r.Context(), id)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	// As in the assignment listing: a restricted principal sees only the scopes
	// that intersect its own, and cannot activate a global definition.
	if uid := s.scopeUserID(r); uid != "" {
		visible := []models.PatchPolicyAssignment{}
		for _, a := range review.Assignments {
			ok, err := s.store.ScopeIntersectsUser(r.Context(), uid, a.ScopeType, a.ScopeID)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			if ok {
				visible = append(visible, a)
			}
		}
		review.Assignments, review.Fingerprint = visible, ""
		if review.Exclusions, err = s.visibleExclusions(r, review.Exclusions); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, review)
}

// activatePatchPolicy switches a patch policy on — approving it when AI Chat or
// MCP proposed it — provided it still matches the review the person read.
func (s *Server) activatePatchPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, id, true) {
		return
	}
	var in struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(r, &in); err != nil || strings.TrimSpace(in.Fingerprint) == "" {
		writeErr(w, http.StatusBadRequest, "fingerprint of the reviewed patch policy required")
		return
	}
	p, approved, err := s.store.ActivatePatchPolicy(r.Context(), id, actorOf(r), in.Fingerprint)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	detail, _ := json.Marshal(map[string]any{"name": p.Name, "approved_proposal": approved})
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.activate", id, detail)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deletePatchPolicy(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, id, true) {
		return
	}
	if err := s.store.DeletePatchPolicy(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.delete", id, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) listPatchPolicyAssignments(w http.ResponseWriter, r *http.Request) {
	policyID := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, policyID, false) {
		return
	}
	a, err := s.store.ListPatchPolicyAssignments(r.Context(), policyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if uid := s.scopeUserID(r); uid != "" {
		filtered := a[:0]
		for _, assignment := range a {
			ok, err := s.store.ScopeIntersectsUser(r.Context(), uid, assignment.ScopeType, assignment.ScopeID)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			if ok {
				filtered = append(filtered, assignment)
			}
		}
		a = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"assignments": a})
}

func (s *Server) addPatchPolicyAssignment(w http.ResponseWriter, r *http.Request) {
	policyID := chi.URLParam(r, "id")
	if !s.requirePatchPolicy(w, r, policyID, true) {
		return
	}
	var in assignmentTarget
	if err := decode(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "scope_type and scope_id are required")
		return
	}
	if !s.requireAssignmentTarget(w, r, &in, models.ScopeClient, models.ScopeSite, models.ScopeAgent) {
		return
	}
	if err := s.store.AddPatchPolicyAssignment(r.Context(), policyID, in.ScopeType, in.ScopeID, in.OS, in.Role); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	name := ""
	if p, err := s.store.GetPatchPolicy(r.Context(), policyID); err == nil {
		name = p.Name
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.assign", policyID, targetAuditDetail(name, in))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true})
}

func (s *Server) deletePatchPolicyAssignment(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "aid")
	a, err := s.store.GetPatchPolicyAssignment(r.Context(), id)
	if err != nil {
		writeErr(w, httpStatusFor(err), err.Error())
		return
	}
	if !s.requirePatchPolicy(w, r, a.PolicyID, true) || !s.requireAssignmentScope(w, r, a.ScopeType, a.ScopeID) {
		return
	}
	if err := s.store.DeletePatchPolicyAssignment(r.Context(), id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.policy.unassign", a.PolicyID,
		targetAuditDetail("", assignmentTarget{ScopeType: a.ScopeType, ScopeID: a.ScopeID, OS: a.OS, Role: a.Role}))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// scanFleetPatches dispatches only to authorized devices and reports each outcome.
func (s *Server) scanFleetPatches(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AgentIDs        []string `json:"agent_ids"`
		RefreshMetadata bool     `json:"refresh_metadata"`
	}
	if err := decode(r, &in); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid scan options")
		return
	}
	f, ok := s.checkedReportFilter(w, r)
	if !ok {
		return
	}
	rows, err := s.store.ComplianceReport(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "unable to list devices")
		return
	}
	allowed := map[string]bool{}
	for _, row := range rows {
		allowed[row.AgentID] = true
	}
	ids := in.AgentIDs
	if len(ids) == 0 {
		for _, row := range rows {
			ids = append(ids, row.AgentID)
		}
	}
	for _, id := range ids {
		if !allowed[id] {
			writeErr(w, http.StatusForbidden, "device is outside your access scope")
			return
		}
	}
	counts := map[string]int{"dispatched": 0, "busy": 0, "offline": 0, "failed": 0}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		_, err := s.patches.DispatchScan(r.Context(), id, in.RefreshMetadata)
		switch {
		case err == nil:
			counts["dispatched"]++
			_ = s.store.AddAudit(r.Context(), actorOf(r), "patch.scan", id, s.patchScanAuditDetail(r, id, in.RefreshMetadata))
		case errors.Is(err, store.ErrPatchScanBusy):
			counts["busy"]++
		case errors.Is(err, patches.ErrOffline):
			counts["offline"]++
		default:
			counts["failed"]++
		}
	}
	writeJSON(w, http.StatusAccepted, counts)
}
