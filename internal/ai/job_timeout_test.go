package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

func TestAIToolSchemasExposeJobTimeout(t *testing.T) {
	byName := map[string]Tool{}
	for _, tool := range Tools() {
		byName[tool.Function.Name] = tool
	}
	for _, name := range []string{"propose_script", "propose_bulk_deploy", "propose_task", "propose_policy", "run_preapproved_action"} {
		tool, ok := byName[name]
		if !ok {
			t.Fatalf("tool %q not found", name)
		}
		raw := string(tool.Function.Parameters)
		if !strings.Contains(raw, `"timeout_sec"`) {
			t.Errorf("tool %q schema does not declare timeout_sec", name)
		}
	}
	editTool, ok := byName["propose_task_edit"]
	if !ok {
		t.Fatal("propose_task_edit not found")
	}
	if !strings.Contains(string(editTool.Function.Parameters), "timeout_sec") {
		t.Error("propose_task_edit description does not list timeout_sec")
	}
}

func TestProposedTaskArgsTimeoutValidation(t *testing.T) {
	tc := ToolContext{Actor: "alice"}
	// Arguments arrive as JSON from AI Chat and MCP clients; decode them as the
	// tools do.
	decode := func(timeout string) (proposedTaskArgs, error) {
		raw := `{"name":"Nightly backup","shell":"bash","script":"restic backup /","schedule_kind":"daily","run_at_minute":120,"timezone":"UTC"` + timeout + `}`
		var in proposedTaskArgs
		err := json.Unmarshal([]byte(raw), &in)
		return in, err
	}

	// Omitted defaults to 600s.
	in, err := decode("")
	if err != nil {
		t.Fatal(err)
	}
	tk, err := in.task(tc)
	if err != nil || tk.TimeoutSec != models.DefaultJobTimeoutSec {
		t.Fatalf("omitted timeout = (%v, %v), want %d", tk, err, models.DefaultJobTimeoutSec)
	}

	// Custom valid timeout preserved, whatever the key's case.
	for _, field := range []string{`,"timeout_sec":7200`, `,"TIMEOUT_SEC":7200`} {
		in, err := decode(field)
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if tk, err := in.task(tc); err != nil || tk.TimeoutSec != 7200 {
			t.Fatalf("%s = (%v, %v), want 7200", field, tk, err)
		}
	}

	// An explicit null, 0, out-of-range value or a second key is refused, not
	// turned into the default.
	for _, field := range []string{`,"timeout_sec":null`, `,"timeout_sec":0`, `,"timeout_sec":-1`, `,"timeout_sec":4`, `,"timeout_sec":86401`, `,"timeout_sec":"600"`, `,"TIMEOUT_SEC":0`, `,"timeout_sec":60,"TIMEOUT_SEC":86400`} {
		if _, err := decode(field); err == nil {
			t.Errorf("proposedTaskArgs%s decoded without error", field)
		}
	}
}

// The agent ends a timed-out job's stderr with "[timed out after …]" and a job
// cut short by an agent restart with "[the agent stopped …]". Neither is JSON,
// and redaction for the model must keep them and the errors before them: they
// are how the assistant learns the job hit its limit.
func TestModelRedactionKeepsAgentNotes(t *testing.T) {
	for _, stderr := range []string{
		"rsync: connection unexpectedly closed\n[timed out after 10m0s]",
		"[timed out after 2h0m0s]",
		"partial output\n[the agent stopped while this job was running; it did not finish]",
		"[note] using cached index",
		"[fatal] disk full",
		"[nightly] backup started",
	} {
		out, cut := redactForModel(stderr)
		if cut || out != stderr {
			t.Errorf("redactForModel(%q) = (%q, %v), want it unchanged", stderr, out, cut)
		}
		j := jobForModel(&models.Job{ID: "j1", Stderr: stderr})
		output, _ := j["device_output"].(map[string]any)
		if output["stderr"] != stderr || j["truncated"] != nil {
			t.Errorf("jobForModel output = %v (truncated %v), want stderr %q kept whole", output, j["truncated"], stderr)
		}
	}
	// A JSON array that starts with a literal is still treated as JSON, so a
	// secret inside a cut-off one stays out.
	const canary = "SYNTHETIC_REDACTION_CANARY_336"
	for _, in := range []string{
		`[true, {"password":"` + canary + `"`,
		`[false,{"password":"` + canary + `"`,
		`[null ,{"password":"` + canary + `"`,
		`log: [true,{"password":"` + canary + `"`,
	} {
		if out, _ := redactForModel(in); strings.Contains(out, canary) {
			t.Errorf("redactForModel(%q) kept the synthetic secret: %q", in, out)
		}
	}
	for _, in := range []string{"[t", "[tr", "[fals", "[nul"} {
		if out, cut := redactForModel(in); !cut || strings.Contains(out, in) {
			t.Errorf("redactForModel(%q) = (%q, %v), want a cut-off literal treated as JSON", in, out, cut)
		}
	}
}

func TestValidateEditedTaskTimeout(t *testing.T) {
	baseObj := map[string]any{
		"name": "Nightly backup", "shell": "bash", "script": "backup.sh",
		"schedule_kind": "interval", "interval_sec": 3600, "timezone": "UTC", "timeout_sec": 600, "enabled": true,
	}

	if err := validateEditedObject(models.EditTask, baseObj, map[string]json.RawMessage{
		"timeout_sec": json.RawMessage(`7200`),
	}); err != nil {
		t.Fatalf("valid timeout_sec edit rejected: %v", err)
	}

	for _, raw := range []string{`0`, `null`, `-1`, `4`, `86401`} {
		if err := validateEditedObject(models.EditTask, baseObj, map[string]json.RawMessage{
			"timeout_sec": json.RawMessage(raw),
		}); err == nil {
			t.Errorf("invalid timeout_sec=%s edit unexpectedly accepted", raw)
		}
	}
}

func TestJobForModelIncludesTimeoutSec(t *testing.T) {
	out := jobForModel(&models.Job{ID: "j1", AgentID: "a1", Type: models.JobRunScript, Shell: "bash", Script: "echo", TimeoutSec: 3600})
	if out["timeout_sec"] != 3600 {
		t.Fatalf("jobForModel timeout_sec = %v, want 3600", out["timeout_sec"])
	}
}

func TestRunPreapprovedActionInvalidTimeoutRejected(t *testing.T) {
	ctx := context.Background()
	tc := ToolContext{Actor: "alice"}
	for _, field := range []string{
		`,"timeout_sec":null`,
		`,"timeout_sec":0`,
		`,"timeout_sec":-1`,
		`,"timeout_sec":4`,
		`,"timeout_sec":86401`,
		`,"timeout_sec":"600"`,
		`,"TIMEOUT_SEC":0`,
		`,"timeout_sec":60,"TIMEOUT_SEC":7200`,
	} {
		raw := json.RawMessage(`{"agent_id":"a1","script_id":"s1"` + field + `}`)
		res := runPreapprovedAction(ctx, tc, raw)
		if !strings.Contains(res.Output, `"error"`) || !strings.Contains(res.Output, "timeout_sec") {
			t.Errorf("runPreapprovedAction(%s) = %s, want timeout_sec error", field, res.Output)
		}
	}
}
