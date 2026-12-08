package models

import (
	"strings"
	"unicode"
)

// How the console names a Mac, set by an administrator (devices.macos_name).
// On some networks a Mac's hostname is a name the network gives it (reported:
// imac.localdomain on a UniFi network) rather than the name set on the Mac.
// The agent reports both, and this chooses which one is the device's Hostname.
const (
	// MacOSNameHostname is the hostname the OS reports, as on every other OS.
	// The default, and the only behaviour before the option existed.
	MacOSNameHostname = "hostname"
	// MacOSNameComputerName is the Computer Name set on the Mac (System
	// Settings → General → Sharing).
	MacOSNameComputerName = "computer_name"
)

// ValidMacOSNameSource reports whether v is a known devices.macos_name value.
func ValidMacOSNameSource(v string) bool {
	return v == MacOSNameHostname || v == MacOSNameComputerName
}

// IsMacOS reports whether an agent's OS is macOS ("darwin" as the agent
// reports it; "macos" as targeting names it).
func IsMacOS(os string) bool {
	return strings.EqualFold(os, "darwin") || strings.EqualFold(os, "macos")
}

// ShownHostname is the name the console shows as a device's Hostname: the
// hostname the OS reports, or on a Mac its Computer Name when the option asks
// for it and the agent reported one. Every other OS keeps its hostname.
func ShownHostname(source, os, reportedHostname, computerName string) string {
	if source == MacOSNameComputerName && computerName != "" && IsMacOS(os) {
		return computerName
	}
	return reportedHostname
}

// maxComputerName bounds the Computer Name kept for a device. macOS keeps it
// far shorter; anything longer is not a name.
const maxComputerName = 255

// CleanComputerName is the Computer Name an agent reported, as the server
// keeps it: valid UTF-8, without control, invisible formatting (such as bidi
// overrides and zero-width characters) or line/paragraph separator
// characters, trimmed, and at most maxComputerName characters. The device
// chooses this text and it can become the device's shown name, in the console,
// job approvals and AI tools, so it is cleaned as CleanLoggedInUser is.
func CleanComputerName(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		if n == maxComputerName {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}
