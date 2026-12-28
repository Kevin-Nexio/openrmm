package ai

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

const triggerCheckID = "11111111-1111-4111-8111-111111111111"

func toolSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	for _, tool := range Tools() {
		if tool.Function.Name == name {
			var schema map[string]any
			if err := json.Unmarshal(tool.Function.Parameters, &schema); err != nil {
				t.Fatal(err)
			}
			return schema
		}
	}
	t.Fatalf("tool %s not found", name)
	return nil
}

func enumOf(t *testing.T, prop any) []string {
	t.Helper()
	var out []string
	for _, v := range prop.(map[string]any)["enum"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

// propose_task offers the kind and its settings with the server's bounds;
// propose_policy's tasks do not offer it at all (#350).
func TestCheckFailureTaskToolSchemas(t *testing.T) {
	props := toolSchema(t, "propose_task")["properties"].(map[string]any)
	if kinds := enumOf(t, props["schedule_kind"]); !strings.Contains(strings.Join(kinds, ","), models.ScheduleCheckFailure) {
		t.Fatalf("propose_task schedule kinds = %v", kinds)
	}
	for name, bounds := range map[string][2]float64{"trigger_cooldown_sec": {60, 86400}, "trigger_max_runs": {1, 100}} {
		p, ok := props[name].(map[string]any)
		if !ok || p["minimum"] != bounds[0] || p["maximum"] != bounds[1] {
			t.Errorf("%s = %v, want %v..%v", name, props[name], bounds[0], bounds[1])
		}
	}
	if p, ok := props["trigger_check_ids"].(map[string]any); !ok || p["maxItems"] != float64(models.MaxTriggerChecks) {
		t.Errorf("trigger_check_ids = %v", props["trigger_check_ids"])
	}
	if p, ok := props["trigger_on_warning"].(map[string]any); !ok || p["type"] != "boolean" {
		t.Errorf("trigger_on_warning = %v", props["trigger_on_warning"])
	}

	tasks := toolSchema(t, "propose_policy")["properties"].(map[string]any)["tasks"].(map[string]any)["items"].(map[string]any)
	item := tasks["properties"].(map[string]any)
	for _, kind := range enumOf(t, item["schedule_kind"]) {
		if kind == models.ScheduleCheckFailure {
			t.Fatal("propose_policy offers a task that runs on check failure")
		}
	}
	for name := range item {
		if strings.HasPrefix(name, "trigger_") {
			t.Fatalf("propose_policy's tasks take %s", name)
		}
	}
}

// What propose_task refuses for a task that runs on check failure before it
// reads or writes anything: a ToolContext with no store would panic past it.
func TestProposeCheckFailureTaskRefusesBeforeWriting(t *testing.T) {
	ctx := context.Background()
	perms := map[string]bool{models.PermTasksManage: true, models.PermChecksView: true}
	args := func(extra string) json.RawMessage {
		return json.RawMessage(`{"name":"Restart Spooler","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure"` + extra + `}`)
	}
	checks := `,"trigger_check_ids":["` + triggerCheckID + `"]`
	for _, c := range []struct {
		name  string
		args  json.RawMessage
		perms map[string]bool
		want  string
	}{
		{"a device target", args(checks + `,"agent_id":"a1"`), perms, "no targets of its own"},
		{"a policy target", args(checks + `,"policy_id":"p1"`), perms, "no targets of its own"},
		{"no check", args(``), perms, "check"},
		{"an id that is not one", args(`,"trigger_check_ids":["Spooler running"]`), perms, "not a valid id"},
		{"a cooldown under a minute", args(checks + `,"trigger_cooldown_sec":59`), perms, "cooldown"},
		{"too many runs", args(checks + `,"trigger_max_runs":101`), perms, "runs"},
		{"no script", json.RawMessage(`{"name":"x","shell":"bash","script":" ","schedule_kind":"on_check_failure"` + checks + `}`), perms, "script is required"},
		{"an unknown shell", json.RawMessage(`{"name":"x","shell":"zsh","script":"x","schedule_kind":"on_check_failure"` + checks + `}`), perms, "unsupported shell"},
		{"no checks.view", args(checks), map[string]bool{models.PermTasksManage: true}, "checks.view"},
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: reached the store (%v)", c.name, r)
				}
			}()
			_, err := proposeTask(ctx, ToolContext{Actor: "mcp:client", Permissions: c.perms}, c.args)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want an error containing %q", c.name, err, c.want)
			}
		}()
	}
}

// The AI chat and MCP both go through Execute: without checks.view the
// proposal is refused there too, and nothing is written.
func TestExecuteProposeCheckFailureTaskNeedsChecksView(t *testing.T) {
	res := Execute(context.Background(), ToolContext{Actor: "mcp:client", Channel: ChannelMCP, Permissions: map[string]bool{models.PermTasksManage: true}},
		"propose_task", json.RawMessage(`{"name":"Restart Spooler","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure","trigger_check_ids":["`+triggerCheckID+`"]}`))
	if !strings.Contains(res.Output, "checks.view") {
		t.Fatalf("output = %s", res.Output)
	}
}

// A policy cannot carry a task that runs on check failure, whatever the
// schema a client cached: it is refused before anything is written.
func TestProposePolicyRefusesACheckFailureTask(t *testing.T) {
	tc := ToolContext{Actor: "mcp:client", Permissions: map[string]bool{models.PermTasksManage: true, models.PermChecksView: true, models.PermPoliciesManage: true}}
	_, err := proposePolicy(context.Background(), tc, json.RawMessage(`{"name":"Printers","tasks":[
		{"name":"Inventory","shell":"bash","script":"true","schedule_kind":"interval","interval_sec":3600},
		{"name":"Restart Spooler","shell":"bash","script":"systemctl restart cups","schedule_kind":"on_check_failure","trigger_check_ids":["`+triggerCheckID+`"]}]}`))
	if err == nil || !strings.Contains(err.Error(), "task 2") || !strings.Contains(err.Error(), "check failure") {
		t.Fatalf("propose_policy: %v", err)
	}
}
