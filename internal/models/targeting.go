package models

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Policy targeting (docs/10, RFC #258). An assignment can narrow its scope to
// devices of one OS and/or one role; empty means any, which is how every
// assignment behaved before. A global assignment covers every device.
const (
	TargetOSWindows = "windows"
	TargetOSMacOS   = "macos"
	TargetOSLinux   = "linux"

	RoleWorkstation = "workstation"
	RoleServer      = "server"

	// ScopeGlobal assigns a policy to every device, through its filters.
	ScopeGlobal = "global"
	// GlobalScopeID is the scope id a global assignment carries.
	GlobalScopeID = "00000000-0000-0000-0000-000000000000"
)

// TargetOSes and DeviceRoles are the values a filter may take.
var (
	TargetOSes  = []string{TargetOSWindows, TargetOSMacOS, TargetOSLinux}
	DeviceRoles = []string{RoleWorkstation, RoleServer}
)

// ValidTargetFilter accepts an empty filter or a known value.
func ValidTargetFilter(os, role string) bool {
	return (os == "" || slices.Contains(TargetOSes, os)) && (role == "" || slices.Contains(DeviceRoles, role))
}

// TargetOS maps an agent's reported OS to the filter vocabulary.
func TargetOS(agentOS string) string {
	if agentOS == "darwin" {
		return TargetOSMacOS
	}
	return agentOS
}

// DetectRole derives a device's role from what its agent reports. Windows
// tells it exactly through its product type (gopsutil's PlatformFamily:
// "Standalone Workstation", "Server", "Server (Domain Controller)"); an agent
// that does not send it yet still names its edition ("Microsoft Windows Server
// 2022 Standard"). A Mac is a workstation. Linux cannot tell a server from a
// desktop reliably, so it has no role until an administrator sets one.
func DetectRole(agentOS, platform, platformFamily string) string {
	switch agentOS {
	case "darwin":
		return RoleWorkstation
	case "windows":
		family := strings.ToLower(strings.TrimSpace(platformFamily))
		switch {
		case strings.HasPrefix(family, "server"):
			return RoleServer
		case strings.Contains(family, "workstation"):
			return RoleWorkstation
		}
		name := strings.ToLower(platform)
		switch {
		case strings.Contains(name, "windows server"), strings.Contains(name, "server 20"):
			return RoleServer
		case strings.TrimSpace(name) != "":
			return RoleWorkstation
		}
	}
	return ""
}

// EffectiveRole is the role policies filter on: the override when set.
func EffectiveRole(detected, override string) string {
	if override != "" {
		return override
	}
	return detected
}

// ScopeRef names a client, a site, a department ("group") or a device
// ("agent") by its id.
type ScopeRef struct {
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
}

// DeviceScope is the ScopeRef of one device.
func DeviceScope(agentID string) ScopeRef { return ScopeRef{ScopeType: ScopeAgent, ScopeID: agentID} }

// String is the reference as "type:id".
func (r ScopeRef) String() string { return r.ScopeType + ":" + r.ScopeID }

// ExceptionScopes are the scopes a policy or patch policy can leave out. Every
// device is not one of them: that is what switching the policy off is for.
var ExceptionScopes = []string{ScopeClient, ScopeSite, ScopeGroup, ScopeAgent}

// ValidateException refuses a scope that cannot be an exception.
func (r ScopeRef) ValidateException() error {
	if !slices.Contains(ExceptionScopes, r.ScopeType) {
		return fmt.Errorf("an exception's scope_type must be client, site, group or agent, not %q", r.ScopeType)
	}
	if r.ScopeID == "" {
		return errors.New("an exception needs a scope_id")
	}
	return nil
}

// PolicyExclusion is a client, site, department or device a policy or patch
// policy leaves out, whichever of its assignments reaches it. Leaving out a
// client, site or department leaves out every device in it at the time the
// policy is resolved, so a device that joins later is left out too.
//
// AgentID and Hostname are set for a device only. They are the form every
// exception had before the other scopes, and stay for clients that read it.
type PolicyExclusion struct {
	AgentID   string `json:"agent_id,omitempty"`
	Hostname  string `json:"hostname,omitempty"`
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id"`
	Name      string `json:"name"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

// Scope is what the exception leaves out.
func (e PolicyExclusion) Scope() ScopeRef {
	if e.ScopeType == "" || e.ScopeType == ScopeAgent {
		if e.ScopeID == "" {
			return DeviceScope(e.AgentID)
		}
		return DeviceScope(e.ScopeID)
	}
	return ScopeRef{ScopeType: e.ScopeType, ScopeID: e.ScopeID}
}
