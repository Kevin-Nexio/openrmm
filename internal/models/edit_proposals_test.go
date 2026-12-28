package models

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func raw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func TestValidateEditChangesKeepsProposalsToEditableFields(t *testing.T) {
	ok := func(kind string, c EditChanges) {
		t.Helper()
		if err := ValidateEditChanges(kind, &c); err != nil {
			t.Errorf("%s %+v refused: %v", kind, c, err)
		}
	}
	bad := func(kind string, c EditChanges, want string) {
		t.Helper()
		err := ValidateEditChanges(kind, &c)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s %+v = %v, want an error about %q", kind, c, err, want)
		}
	}
	p, id := uuid.NewString(), uuid.NewString()
	ok(EditScript, EditChanges{Fields: map[string]json.RawMessage{"body": raw("echo hi")}})
	ok(EditCheck, EditChanges{Fields: map[string]json.RawMessage{"interval_sec": raw(600)}, Attach: []Attachment{{PolicyID: &p}}})
	ok(EditTask, EditChanges{Fields: map[string]json.RawMessage{
		"trigger_check_ids": raw([]string{"c1"}), "trigger_on_warning": raw(true), "trigger_cooldown_sec": raw(600), "trigger_max_runs": raw(5),
	}})
	ok(EditPolicy, EditChanges{Fields: map[string]json.RawMessage{"enabled": raw(false)}, AddAssignments: []EditAssignment{{ScopeType: "global"}}})
	ok(EditPatchPolicy, EditChanges{RemoveAssignments: []EditAssignment{{ID: id}}, ExcludeDevices: []string{id}})
	ok(EditPolicy, EditChanges{ExcludeScopes: []ScopeRef{{ScopeType: "client", ScopeID: id}, {ScopeType: "site", ScopeID: id}, {ScopeType: "group", ScopeID: id}, {ScopeType: "agent", ScopeID: id}}})
	ok(EditPatchPolicy, EditChanges{IncludeScopes: []ScopeRef{{ScopeType: "group", ScopeID: id}}})
	bad(EditScript, EditChanges{Fields: map[string]json.RawMessage{"ai_release": raw(true)}}, "cannot be changed")
	bad(EditCheck, EditChanges{Fields: map[string]json.RawMessage{"approved_by": raw("me")}}, "cannot be changed")
	bad(EditTask, EditChanges{Fields: map[string]json.RawMessage{"proposed_by": raw("")}}, "cannot be changed")
	bad(EditPolicy, EditChanges{Fields: map[string]json.RawMessage{"enabled": raw(true)}}, "activation review")
	bad(EditScript, EditChanges{Attach: []Attachment{{PolicyID: &p}}}, "no attachments")
	bad(EditCheck, EditChanges{ExcludeDevices: []string{"d1"}}, "no assignments")
	bad(EditCheck, EditChanges{Attach: []Attachment{{}}}, "exactly one")
	bad(EditPolicy, EditChanges{AddAssignments: []EditAssignment{{}}}, "scope_type")
	bad("device", EditChanges{}, "unknown kind")
	if err := ValidateEditChanges(EditCheck, &EditChanges{}); !errors.Is(err, ErrEmptyEdit) {
		t.Errorf("empty proposal = %v", err)
	}
	many := make([]string, MaxEditListItems+1)
	bad(EditPolicy, EditChanges{ExcludeDevices: many}, "at most")
	bad(EditPolicy, EditChanges{ExcludeDevices: many[:MaxEditListItems], ExcludeScopes: []ScopeRef{{ScopeType: "site", ScopeID: "s"}}}, "at most")
	bad(EditTask, EditChanges{ExcludeScopes: []ScopeRef{{ScopeType: "site", ScopeID: "s"}}}, "no assignments")
	bad(EditPolicy, EditChanges{ExcludeScopes: []ScopeRef{{ScopeType: "global", ScopeID: GlobalScopeID}}}, "client, site, group or agent")
	bad(EditPatchPolicy, EditChanges{IncludeScopes: []ScopeRef{{ScopeType: "site"}}}, "scope_id")
	notID := "WINDOWS-TEST"
	bad(EditPolicy, EditChanges{IncludeDevices: []string{notID}}, "is not an id")
	bad(EditPolicy, EditChanges{ExcludeDevices: []string{""}}, "is not an id")
	bad(EditPolicy, EditChanges{AddAssignments: []EditAssignment{{ScopeType: "site", ScopeID: notID}}}, "is not an id")
	bad(EditPatchPolicy, EditChanges{RemoveAssignments: []EditAssignment{{ID: notID}}}, "is not an id")
	bad(EditPolicy, EditChanges{ExcludeScopes: []ScopeRef{{ScopeType: "site", ScopeID: notID}}}, "is not an id")
	bad(EditTask, EditChanges{Detach: []Attachment{{AgentID: &notID}}}, "is not an id")
}

// The database takes an id in any spelling, so the review has to show the
// change whichever spelling the proposal used.
func TestProposedViewShowsAChangeInAnySpellingOfAnID(t *testing.T) {
	device, site, policy, assignment := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	for name, spell := range map[string]func(string) string{
		"canonical": func(s string) string { return s },
		"uppercase": strings.ToUpper,
		"braces":    func(s string) string { return "{" + s + "}" },
		"no dashes": func(s string) string { return strings.ReplaceAll(s, "-", "") },
		"spaces":    func(s string) string { return " " + s + " " },
	} {
		t.Run(name, func(t *testing.T) {
			cur := EditView{Fields: map[string]any{}, Exclusions: []string{device},
				ExcludedScopes: []ScopeRef{{ScopeType: "site", ScopeID: site}},
				Assignments:    []EditAssignment{{ID: assignment, ScopeType: "global"}, {ID: uuid.NewString(), ScopeType: "site", ScopeID: site}}}
			c := &EditChanges{IncludeDevices: []string{spell(device)},
				IncludeScopes:     []ScopeRef{{ScopeType: "site", ScopeID: spell(site)}},
				RemoveAssignments: []EditAssignment{{ID: spell(assignment)}, {ScopeType: "site", ScopeID: spell(site)}}}
			if err := ValidateEditChanges(EditPolicy, c); err != nil {
				t.Fatal(err)
			}
			if p := ProposedView(cur, c); len(p.Exclusions)+len(p.ExcludedScopes)+len(p.Assignments) != 0 {
				t.Errorf("the review still shows what the edit removes: %+v", p)
			}

			own := spell(device)
			cur = EditView{Fields: map[string]any{}, Attachments: []string{"agent:" + device}}
			c = &EditChanges{Detach: []Attachment{{AgentID: &own}}, Attach: []Attachment{{PolicyID: strptr(spell(policy))}}}
			if err := ValidateEditChanges(EditCheck, c); err != nil {
				t.Fatal(err)
			}
			if p := ProposedView(cur, c); strings.Join(p.Attachments, ",") != "policy:"+policy {
				t.Errorf("attachments = %v", p.Attachments)
			}
			if own != spell(device) {
				t.Error("the caller's string was changed")
			}
		})
	}
}

func TestProposedViewAndHash(t *testing.T) {
	cur := EditView{
		Fields:      map[string]any{"name": "disk", "interval_sec": float64(300)},
		Attachments: []string{"policy:b", "agent:x"},
		Assignments: []EditAssignment{{ID: "a2", ScopeType: "site", ScopeID: "s"}, {ID: "a1", ScopeType: "client", ScopeID: "c"}},
		Exclusions:  []string{"d2", "d1"},
	}
	cur.Normalize()
	again := EditView{Fields: map[string]any{"interval_sec": float64(300), "name": "disk"}, Attachments: []string{"agent:x", "policy:b"},
		Assignments: []EditAssignment{{ID: "a1", ScopeType: "client", ScopeID: "c"}, {ID: "a2", ScopeType: "site", ScopeID: "s"}}, Exclusions: []string{"d1", "d2"}}
	again.Normalize()
	if cur.Hash() != again.Hash() {
		t.Fatal("the same view in another order hashes differently")
	}
	a := "a"
	p := ProposedView(cur, &EditChanges{
		Fields: map[string]json.RawMessage{"interval_sec": raw(600)},
		Attach: []Attachment{{PolicyID: &a}}, Detach: []Attachment{{AgentID: strptr("x")}},
		AddAssignments:    []EditAssignment{{ScopeType: "global"}},
		RemoveAssignments: []EditAssignment{{ScopeType: "site", ScopeID: "s"}},
		ExcludeDevices:    []string{"d3"}, IncludeDevices: []string{"d1"},
	})
	if p.Fields["interval_sec"] != float64(600) || p.Fields["name"] != "disk" {
		t.Errorf("fields = %v", p.Fields)
	}
	if strings.Join(p.Attachments, ",") != "policy:a,policy:b" {
		t.Errorf("attachments = %v", p.Attachments)
	}
	if len(p.Assignments) != 2 || p.Assignments[1].ID != "a1" || p.Assignments[0].ScopeType != "global" {
		t.Errorf("assignments = %+v", p.Assignments)
	}
	if strings.Join(p.Exclusions, ",") != "d2,d3" {
		t.Errorf("exclusions = %v", p.Exclusions)
	}
	if cur.Hash() == p.Hash() {
		t.Error("a change did not change the hash")
	}
	if cur.Fields["interval_sec"] != float64(300) {
		t.Error("ProposedView changed the current view")
	}

	// Trigger check ids seal order-independently and detect changes.
	t1 := EditView{Fields: map[string]any{"schedule_kind": ScheduleCheckFailure, "trigger_check_ids": []any{"c2", "c1"}, "trigger_cooldown_sec": float64(900)}}
	t2 := EditView{Fields: map[string]any{"schedule_kind": ScheduleCheckFailure, "trigger_check_ids": []string{"c1", "c2"}, "trigger_cooldown_sec": float64(900)}}
	t1.Normalize()
	t2.Normalize()
	if t1.Hash() != t2.Hash() {
		t.Fatal("trigger_check_ids order changed the edit view hash")
	}
	t3 := ProposedView(t1, &EditChanges{Fields: map[string]json.RawMessage{"trigger_check_ids": raw([]string{"c1"})}})
	if t3.Hash() == t1.Hash() {
		t.Fatal("changing trigger_check_ids did not change the edit view hash")
	}
}

func strptr(s string) *string { return &s }

// Exceptions of every scope show in the proposed view; a device named through
// exclude_scopes or include_scopes is the same exception as through the
// device lists.
func TestProposedViewExceptions(t *testing.T) {
	cur := EditView{Fields: map[string]any{"name": "Servers"}, Exclusions: []string{"d1", "d2"},
		ExcludedScopes: []ScopeRef{{ScopeType: "site", ScopeID: "s1"}, {ScopeType: "client", ScopeID: "c1"}}}
	cur.Normalize()
	if cur.ExcludedScopes[0].ScopeType != "client" {
		t.Fatalf("not normalized: %+v", cur.ExcludedScopes)
	}
	c := &EditChanges{
		ExcludeDevices: []string{"d3"}, IncludeDevices: []string{"d1"},
		ExcludeScopes: []ScopeRef{{ScopeType: "group", ScopeID: "g1"}, {ScopeType: "agent", ScopeID: "d3"}, {ScopeType: "agent", ScopeID: "d4"}},
		IncludeScopes: []ScopeRef{{ScopeType: "site", ScopeID: "s1"}, {ScopeType: "agent", ScopeID: "d2"}},
	}
	p := ProposedView(cur, c)
	if strings.Join(p.Exclusions, ",") != "d3,d4" {
		t.Errorf("devices left out = %v", p.Exclusions)
	}
	if len(p.ExcludedScopes) != 2 || p.ExcludedScopes[0].String() != "client:c1" || p.ExcludedScopes[1].String() != "group:g1" {
		t.Errorf("scopes left out = %+v", p.ExcludedScopes)
	}
	if len(cur.Exclusions) != 2 || len(cur.ExcludedScopes) != 2 {
		t.Error("ProposedView changed the current view")
	}
	// Applied one step per exception: d3, named twice, is one.
	if got := c.Exclusions(); len(got) != 3 {
		t.Errorf("exceptions to add = %+v", got)
	}
}
