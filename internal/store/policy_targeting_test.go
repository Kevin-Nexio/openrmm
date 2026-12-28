package store

import (
	"strings"
	"testing"

	"github.com/p1ngu/rmm/internal/models"
)

func TestDetectedRole(t *testing.T) {
	for _, tc := range []struct {
		os, data, want string
	}{
		{"windows", `{"os":"windows","platform":"Microsoft Windows Server 2022 Standard","platform_family":"Server"}`, models.RoleServer},
		{"windows", `{"os":"windows","platform":"Microsoft Windows 11 Pro"}`, models.RoleWorkstation},
		{"darwin", `{"os":"darwin"}`, models.RoleWorkstation},
		{"linux", `{"os":"linux","platform":"ubuntu"}`, ""},
		// The enrolled OS decides, not the one the snapshot claims: a Linux
		// device saying it is Windows Server gets no role.
		{"linux", `{"os":"windows","platform":"Microsoft Windows Server 2022","platform_family":"Server"}`, ""},
		{"windows", `{"hostname":"x"}`, ""},
		{"", `{"os":"windows","platform_family":"Server"}`, ""},
		{"windows", `not json`, ""},
	} {
		if role := detectedRole(tc.os, []byte(tc.data)); role != tc.want {
			t.Errorf("%s %s -> %q, want %q", tc.os, tc.data, role, tc.want)
		}
	}
}

// The reach fragments are one definition every resolution query shares: they
// honour the switch, the global scope, both filters, the override and the
// exclusions, for whichever device alias the caller uses.
func TestReachFragmentsCoverEveryRule(t *testing.T) {
	reach := policiesReachingSQL("dev")
	for _, want := range []string{activePoliciesSQL, "'global'", "rpa.os = ''", "rpa.role = ''", "dev.role_override", "dev.os_role",
		"'darwin' THEN 'macos'", "rs.id = dev.site_id",
		"AND NOT EXISTS (SELECT 1 FROM policy_exclusions xcl WHERE xcl.policy_id = rpa.policy_id"} {
		if !strings.Contains(reach, want) {
			t.Errorf("policiesReachingSQL lacks %q", want)
		}
	}
	patch := patchPolicyReachesSQL("pp", "dev")
	for _, want := range []string{"patch_policy_assignments", "ppa.os = ''",
		"AND NOT EXISTS (SELECT 1 FROM patch_policy_exclusions xcl WHERE xcl.policy_id = pp.id"} {
		if !strings.Contains(patch, want) {
			t.Errorf("patchPolicyReachesSQL lacks %q", want)
		}
	}
	// An exception covers the scopes an assignment covers, in both kinds of
	// policy and in the alert rules' own query.
	for name, sql := range map[string]string{"policiesReachingSQL": reach, "patchPolicyReachesSQL": patch,
		"governingCandidates": strings.ReplaceAll(governingCandidates, "= a.", "= dev.")} {
		_, exceptions, found := strings.Cut(sql, "policy_exclusions xcl")
		if !found {
			t.Errorf("%s does not read the exceptions", name)
			continue
		}
		for _, want := range []string{"xcl.scope_type = 'agent'  AND xcl.scope_id = dev.id", "xcl.scope_type = 'group'  AND xcl.scope_id = dev.group_id",
			"xcl.scope_type = 'site'   AND xcl.scope_id = dev.site_id", "xcl.scope_type = 'client' AND xcl.scope_id = (SELECT rs.client_id"} {
			if !strings.Contains(exceptions, want) {
				t.Errorf("%s: an exception lacks %q", name, want)
			}
		}
	}
	if err := validateAssignmentTarget(models.ScopeGlobal, "some-client", "", ""); err == nil {
		t.Fatal("a global assignment with a scope id was accepted")
	}
	if err := validateAssignmentTarget(models.ScopeClient, "c1", "beos", ""); err == nil {
		t.Fatal("an unknown OS filter was accepted")
	}
	if err := validateAssignmentTarget(models.ScopeGlobal, models.GlobalScopeID, models.TargetOSWindows, models.RoleServer); err != nil {
		t.Fatal(err)
	}
}
