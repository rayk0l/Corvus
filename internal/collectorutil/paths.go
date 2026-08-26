package collectorutil

import (
	"strings"
)

// userlandPathMarkers are directory fragments that indicate a
// user-writable location — where unsigned binaries are most likely to be
// planted. Port of legacy is_suspicious_userland_path.
// All markers use forward slashes; input is normalised before matching.
var userlandPathMarkers = []string{
	"/temp/", "/tmp/", "/downloads/", "/home/", "/appdata/",
}

// IsSuspiciousUserlandPath reports whether the executable path lives in a
// user-writable staging area.
func IsSuspiciousUserlandPath(exePath string) bool {
	if exePath == "" {
		return false
	}
	lower := strings.ToLower(strings.ReplaceAll(exePath, "\\", "/"))
	for _, m := range userlandPathMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}
