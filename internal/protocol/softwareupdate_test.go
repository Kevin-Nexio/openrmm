package protocol

import "testing"

func TestSoftwareUpdateTitle(t *testing.T) {
	for _, c := range []struct{ in, title, version string }{
		{"\tTitle: macOS 27.2.1, Version: 27.2.1, Size: 6069131KiB, Recommended: YES, Action: restart,", "macOS 27.2.1", "27.2.1"},
		{"Title: Safari, Version: 18.1, Size: 160000KiB, Recommended: YES,", "Safari 18.1", "18.1"},
		{"Title: Command Line Tools for Xcode, 16.0, Version: 16.0, Size: 700000KiB,", "Command Line Tools for Xcode, 16.0", "16.0"},
		{"Title: Background Security Improvement, Version: 1, Size: 10KiB,", "Background Security Improvement 1", "1"},
		{"Title: XProtect,", "XProtect", ""},
		// Older macOS printed a different line; it is kept as it was.
		{"\tSafari (12.1.1), 67626K [recommended]", "Safari (12.1.1), 67626K [recommended]", ""},
		{"Title: , Version: 2,", "Title: , Version: 2,", "2"},
	} {
		title, version := SoftwareUpdateTitle(c.in)
		if title != c.title || version != c.version {
			t.Errorf("SoftwareUpdateTitle(%q) = %q, %q; want %q, %q", c.in, title, version, c.title, c.version)
		}
	}
}
