package models

import (
	"testing"

	"github.com/google/uuid"
)

func TestNotificationRouteUpdateValidate(t *testing.T) {
	u1 := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	u2 := "11111111-1111-1111-1111-111111111111"

	r := NotificationRouteUpdate{Mode: "selected", UserIDs: []string{u1, u2, u1}}
	if err := r.Validate(); err != nil {
		t.Fatalf("valid selected route rejected: %v", err)
	}
	if len(r.UserIDs) != 2 || r.UserIDs[0] != u2 || r.UserIDs[1] != u1 {
		t.Fatalf("expected sorted deduped IDs, got %v", r.UserIDs)
	}

	inherit := NotificationRouteUpdate{Mode: "inherit"}
	if err := inherit.Validate(); err != nil {
		t.Fatalf("valid inherit route rejected: %v", err)
	}
	if len(inherit.UserIDs) != 0 {
		t.Fatalf("expected empty user_ids for inherit, got %v", inherit.UserIDs)
	}

	// A restricted editor may submit no visible picks and keep only accounts
	// outside its view; the store refuses a selection that would be stored empty.
	keepHidden := NotificationRouteUpdate{Mode: "selected"}
	if err := keepHidden.Validate(); err != nil || keepHidden.UserIDs == nil || len(keepHidden.UserIDs) != 0 {
		t.Fatalf("empty selected request = %v %#v, want valid with empty user_ids", err, keepHidden.UserIDs)
	}

	maxIDs := make([]string, MaxNotificationRouteRecipients)
	for i := range maxIDs {
		maxIDs[i] = uuid.NewString()
	}
	atLimit := NotificationRouteUpdate{Mode: "selected", UserIDs: maxIDs}
	if err := atLimit.Validate(); err != nil {
		t.Fatalf("route at exact recipient limit rejected: %v", err)
	}

	overLimit := append(append([]string{}, maxIDs...), uuid.NewString())
	for name, bad := range map[string]NotificationRouteUpdate{
		"empty_mode":     {Mode: ""},
		"unknown_mode":   {Mode: "automatic"},
		"inherit_users":  {Mode: "inherit", UserIDs: []string{u1}},
		"invalid_uuid":   {Mode: "selected", UserIDs: []string{"not-a-uuid"}},
		"over_limit":     {Mode: "selected", UserIDs: overLimit},
		"over_limit_dup": {Mode: "selected", UserIDs: append(append([]string{}, maxIDs...), maxIDs[0])},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("case %s: expected validation error, got nil", name)
		}
	}
}
