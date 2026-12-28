package models

import "testing"

// A device's role is detected from what its agent reports: Windows by product
// type, or by edition name for agents that do not send it; a Mac is a
// workstation; Linux has none until an administrator sets one.
func TestDetectRole(t *testing.T) {
	for _, tc := range []struct {
		os, platform, family, want string
	}{
		{"windows", "Microsoft Windows 11 Pro", "Standalone Workstation", RoleWorkstation},
		{"windows", "Microsoft Windows Server 2022 Datacenter", "Server", RoleServer},
		{"windows", "Microsoft Windows Server 2019 Standard", "Server (Domain Controller)", RoleServer},
		// Older agents send no product type: the edition name decides.
		{"windows", "Microsoft Windows Server 2016 Standard", "", RoleServer},
		{"windows", "Microsoft Windows 10 Enterprise", "", RoleWorkstation},
		// The product type wins over a misleading name.
		{"windows", "Contoso Server Edition", "Standalone Workstation", RoleWorkstation},
		{"windows", "", "", ""},
		{"darwin", "darwin", "", RoleWorkstation},
		{"linux", "ubuntu", "debian", ""},
		{"linux", "rocky", "rhel", ""},
		{"freebsd", "freebsd", "", ""},
	} {
		if got := DetectRole(tc.os, tc.platform, tc.family); got != tc.want {
			t.Errorf("DetectRole(%q, %q, %q) = %q, want %q", tc.os, tc.platform, tc.family, got, tc.want)
		}
	}
	if EffectiveRole(RoleWorkstation, RoleServer) != RoleServer || EffectiveRole(RoleServer, "") != RoleServer || EffectiveRole("", "") != "" {
		t.Fatal("the override must win, and detection apply without one")
	}
	if TargetOS("darwin") != TargetOSMacOS || TargetOS("windows") != TargetOSWindows {
		t.Fatal("OS vocabulary")
	}
	for _, ok := range [][2]string{{"", ""}, {"windows", ""}, {"", "server"}, {"macos", "workstation"}, {"linux", "server"}} {
		if !ValidTargetFilter(ok[0], ok[1]) {
			t.Errorf("valid filter %v refused", ok)
		}
	}
	for _, bad := range [][2]string{{"darwin", ""}, {"Windows", ""}, {"", "Server"}, {"", "desktop"}, {"android", ""}} {
		if ValidTargetFilter(bad[0], bad[1]) {
			t.Errorf("invalid filter %v accepted", bad)
		}
	}
}

// The activation review seals each assignment's filters and the devices left
// out: narrowing, widening or excluding after the review was read changes it.
func TestPolicyReviewSealsTargeting(t *testing.T) {
	base := func() *PolicyReview {
		return &PolicyReview{Policy: Policy{ID: "p1", Name: "Servers"},
			Assignments: []PolicyAssignment{{ID: "a1", ScopeType: ScopeClient, ScopeID: "c1", OS: TargetOSWindows, Role: RoleServer}},
			Exclusions:  []PolicyExclusion{{AgentID: "d1"}, {AgentID: "d2"}}}
	}
	ref := base()
	ref.Seal()
	swapped := base()
	swapped.Exclusions[0], swapped.Exclusions[1] = swapped.Exclusions[1], swapped.Exclusions[0]
	swapped.Seal()
	if swapped.Fingerprint != ref.Fingerprint {
		t.Fatal("exclusion order changed the fingerprint")
	}
	for name, change := range map[string]func(r *PolicyReview){
		"role widened": func(r *PolicyReview) { r.Assignments[0].Role = "" },
		"os changed":   func(r *PolicyReview) { r.Assignments[0].OS = TargetOSLinux },
		"made global": func(r *PolicyReview) {
			r.Assignments[0].ScopeType, r.Assignments[0].ScopeID = ScopeGlobal, GlobalScopeID
		},
		"device put back": func(r *PolicyReview) { r.Exclusions = r.Exclusions[:1] },
		"device excluded": func(r *PolicyReview) { r.Exclusions = append(r.Exclusions, PolicyExclusion{AgentID: "d3"}) },
	} {
		r := base()
		change(r)
		r.Seal()
		if r.Fingerprint == ref.Fingerprint {
			t.Errorf("%s: fingerprint unchanged", name)
		}
	}
	patch := &PatchPolicyReview{Policy: PatchPolicy{ID: "pp"}, Assignments: []PatchPolicyAssignment{{ScopeType: ScopeSite, ScopeID: "s1"}}}
	patch.Seal()
	filtered := &PatchPolicyReview{Policy: PatchPolicy{ID: "pp"}, Assignments: []PatchPolicyAssignment{{ScopeType: ScopeSite, ScopeID: "s1", Role: RoleServer}}}
	filtered.Seal()
	excluded := &PatchPolicyReview{Policy: PatchPolicy{ID: "pp"}, Assignments: patch.Assignments, Exclusions: []PolicyExclusion{{AgentID: "d1"}}}
	excluded.Seal()
	if patch.Fingerprint == filtered.Fingerprint || patch.Fingerprint == excluded.Fingerprint {
		t.Fatal("a patch policy review does not seal filters and exclusions")
	}
}

// A review opened, or an edit proposed, before an update must still be good
// after it when nothing about the policy changed. These hashes were computed
// by the release whose exceptions were devices only: the exceptions that can
// also be a client, a site or a department must not move them.
func TestDeviceOnlyExceptionsKeepTheirFingerprint(t *testing.T) {
	const a, b = "0b9d3a52-6a0e-4f3e-9a51-3f1c7d2e4a10", "f3c1a7de-52b4-4a6d-8f0e-1d2c3b4a5968"
	devices := []PolicyExclusion{
		{ScopeType: ScopeAgent, ScopeID: b, Name: "PC-B", AgentID: b, Hostname: "PC-B"},
		{ScopeType: ScopeAgent, ScopeID: a, Name: "PC-A", AgentID: a, Hostname: "PC-A"},
	}
	policy := func(es []PolicyExclusion) string {
		r := sampleReview()
		r.Exclusions = es
		r.Seal()
		return r.Fingerprint
	}
	patch := func(es []PolicyExclusion) string {
		r := &PatchPolicyReview{Policy: PatchPolicy{ID: "pp1", Name: "Weekend", AutoApprove: []string{PatchClassSecurity}, AutoApproveAgeDays: 7,
			WindowDays: []int{0, 6}, WindowStartMin: 120, WindowEndMin: 300, Timezone: "UTC", Reboot: RebootIfRequired, ProposedBy: "mcp:claude"},
			Assignments: []PatchPolicyAssignment{{ID: "a1", ScopeType: ScopeGlobal, ScopeID: GlobalScopeID, OS: TargetOSWindows}}, Exclusions: es}
		r.Seal()
		return r.Fingerprint
	}
	view := func(es []PolicyExclusion) string {
		v := EditView{Fields: map[string]any{"name": "Servers", "enabled": true}, Assignments: []EditAssignment{{ID: "a1", ScopeType: ScopeGlobal, ScopeID: GlobalScopeID}}}
		for _, e := range es {
			v.Exclude(e.Scope())
		}
		v.Normalize()
		return v.Hash()
	}
	for _, tc := range []struct {
		name           string
		hash           func([]PolicyExclusion) string
		none, withDevs string
	}{
		{"policy review", policy, "07295cd82c66270c461e52c561fe9832d573e5d5944cf995c862ff6b0611eba8", "dd08963ba382d2424ed46c42bb72ce8c05dbf5c14140cfa657c6c98dc41d4361"},
		{"patch policy review", patch, "82332c8ef321b5c3791a11c74e8c0f9703a3ce38b43f95e8ccffe166568fde04", "3dd7bb5009443b341ce397d67fab348e9bf722b791649d69b8480bfbca37b596"},
		{"edit view", view, "c2aa5b9fb560a2c30a8b570cd261ac55f1fbc1664bfdc1d26876f00435e9813d", "1c8df65d4f757ba9732092643bd7d93ea0cb69ea1a190b65f21f589536d67168"},
	} {
		if got := tc.hash(nil); got != tc.none {
			t.Errorf("%s without exceptions = %s, want %s", tc.name, got, tc.none)
		}
		if got := tc.hash(devices); got != tc.withDevs {
			t.Errorf("%s with devices left out = %s, want %s", tc.name, got, tc.withDevs)
		}
		// Every other scope moves it, each its own way: the same id as a site
		// is not the same exception as a department, or as a device.
		seen := map[string]string{tc.none: "none", tc.withDevs: "two devices"}
		for _, scopeType := range ExceptionScopes {
			got := tc.hash([]PolicyExclusion{{ScopeType: scopeType, ScopeID: a}})
			if other, dup := seen[got]; dup {
				t.Errorf("%s: leaving out a %s seals like %s", tc.name, scopeType, other)
			}
			seen[got] = scopeType
		}
		one := []PolicyExclusion{{ScopeType: ScopeSite, ScopeID: a}, {ScopeType: ScopeClient, ScopeID: b}, devices[0]}
		two := []PolicyExclusion{devices[0], {ScopeType: ScopeClient, ScopeID: b}, {ScopeType: ScopeSite, ScopeID: a}}
		if tc.hash(one) != tc.hash(two) {
			t.Errorf("%s: the order of the exceptions changed the hash", tc.name)
		}
	}
}

func TestValidateException(t *testing.T) {
	for _, scopeType := range []string{ScopeClient, ScopeSite, ScopeGroup, ScopeAgent} {
		if err := (ScopeRef{ScopeType: scopeType, ScopeID: "x"}).ValidateException(); err != nil {
			t.Errorf("%s refused: %v", scopeType, err)
		}
	}
	for _, bad := range []ScopeRef{{}, {ScopeType: ScopeSite}, {ScopeType: ScopeGlobal, ScopeID: GlobalScopeID}, {ScopeType: "Site", ScopeID: "x"}, {ScopeType: "department", ScopeID: "x"}} {
		if err := bad.ValidateException(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
