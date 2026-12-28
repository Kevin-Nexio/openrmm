package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/store"
)

// An external assistant's proposals, end to end over a real MCP session: each
// one leaves an entry by "ai:mcp:<credential>" naming the new object, never
// its script or settings, and a refused proposal leaves none.
func TestMCPProposalsAreAuditedIntegration(t *testing.T) {
	f := newMCPFixture(t)
	const secret = "s3cr3t-must-stay-on-the-proposal"
	suffix := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	perms := map[string]bool{
		models.PermMCPUse: true, models.PermDevicesView: true,
		models.PermChecksView: true, models.PermChecksManage: true,
		models.PermScriptsView: true, models.PermScriptsManage: true, models.PermScriptsVariables: true,
	}
	operator := Identity{Actor: "operator-" + suffix, Principal: "token:operator", Permissions: perms}
	s := f.session(t, operator)

	entries := func(action, name string) []models.AuditEntry {
		t.Helper()
		all, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: action, Limit: 200})
		if err != nil {
			t.Fatal(err)
		}
		var out []models.AuditEntry
		for _, e := range all {
			var d map[string]any
			if e.Action == action && json.Unmarshal(e.Detail, &d) == nil && d["name"] == name {
				out = append(out, e)
			}
		}
		return out
	}
	only := func(action, name string) (models.AuditEntry, map[string]any) {
		t.Helper()
		got := entries(action, name)
		if len(got) != 1 {
			t.Fatalf("%s %q: %d entries, want 1", action, name, len(got))
		}
		e := got[0]
		if e.Actor != "ai:mcp:"+operator.Actor {
			t.Errorf("%s actor = %q, want the assistant acting for the credential", action, e.Actor)
		}
		if strings.Contains(string(e.Detail), secret) {
			t.Errorf("%s detail carries the proposal's content: %s", action, e.Detail)
		}
		var d map[string]any
		_ = json.Unmarshal(e.Detail, &d)
		return e, d
	}

	// A check for one device.
	checkName := "Gateway " + suffix
	callText(t, f.ctx, s, "propose_check", map[string]any{
		"agent_id": f.theirAgent, "type": "ping", "name": checkName,
		"config": map[string]any{"host": "10.0.0.1", "note": secret}, "interval_sec": 60,
	})
	e, d := only("check.propose", checkName)
	if d["agent_id"] != f.theirAgent || d["type"] != "ping" || d["interval_sec"] != float64(60) {
		t.Errorf("check.propose detail = %v", d)
	}
	if c, err := f.st.GetCheck(f.ctx, e.Target); err != nil || c.Name != checkName || c.Enabled || c.ProposedBy == "" {
		t.Errorf("check.propose target %s is not the disabled proposal: %+v %v", e.Target, c, err)
	}

	// A library script, awaiting review.
	scriptName := "Map drive " + suffix
	callText(t, f.ctx, s, "propose_library_script", map[string]any{
		"name": scriptName, "description": "maps the share", "shell": "bash", "body": "mount -o password=" + secret,
	})
	e, d = only("script.propose", scriptName)
	if d["shell"] != "bash" {
		t.Errorf("script.propose detail = %v", d)
	}
	if sc, err := f.st.GetScript(f.ctx, e.Target); err != nil || sc.Name != scriptName {
		t.Errorf("script.propose target %s is not the proposed script: %v", e.Target, err)
	}

	// A script variable: its name, whether it is secret, never a value.
	variable := "E2E_" + strings.ToUpper(suffix)
	callText(t, f.ctx, s, "propose_script_variable", map[string]any{"name": variable, "description": "share password", "secret": true})
	if _, d = only("script_variable.propose", variable); d["secret"] != true {
		t.Errorf("script_variable.propose detail = %v", d)
	}

	// Refused proposals change nothing and record nothing: an interval out of
	// range, and a device outside a restricted credential's scope.
	refused := "Refused " + suffix
	callText(t, f.ctx, s, "propose_check", map[string]any{
		"agent_id": f.theirAgent, "type": "ping", "name": refused, "config": map[string]any{"host": "10.0.0.1"}, "interval_sec": 5,
	})
	scoped := f.identity()
	scoped.Permissions[models.PermChecksManage] = true
	scoped.Permissions[models.PermChecksView] = true
	callText(t, f.ctx, f.session(t, scoped), "propose_check", map[string]any{
		"agent_id": f.theirAgent, "type": "ping", "name": refused, "config": map[string]any{"host": "10.0.0.1"},
	})
	if got := entries("check.propose", refused); len(got) != 0 {
		t.Errorf("refused proposals wrote %d entries", len(got))
	}
}
