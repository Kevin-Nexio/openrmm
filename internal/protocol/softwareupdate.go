package protocol

import "strings"

// SoftwareUpdateTitle reads the detail line macOS `softwareupdate -l` prints
// under each label, such as
//
//	Title: Safari, Version: 18.1, Size: 160000KiB, Recommended: YES,
//
// and returns the update's display name ("Safari 18.1") and version. A line in
// any other form comes back trimmed, with no version. The agent uses it when it
// scans, and the server uses it to tidy titles an older agent sent whole.
func SoftwareUpdateTitle(detail string) (title, version string) {
	d := strings.TrimSpace(detail)
	if !strings.HasPrefix(d, "Title:") {
		return d, ""
	}
	rest := strings.TrimSpace(strings.TrimPrefix(d, "Title:"))
	// The name may itself contain commas, so it ends at the first known field.
	end := len(rest)
	for _, field := range []string{", Version:", ", Size:", ", Recommended:", ", Action:"} {
		if i := strings.Index(rest, field); i >= 0 && i < end {
			end = i
		}
	}
	title = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest[:end]), ","))
	if i := strings.Index(rest, "Version:"); i >= 0 {
		v := rest[i+len("Version:"):]
		if j := strings.Index(v, ","); j >= 0 {
			v = v[:j]
		}
		version = strings.TrimSpace(v)
	}
	if title == "" {
		return d, version
	}
	if version != "" && !strings.Contains(title, version) {
		title += " " + version
	}
	return title, version
}
