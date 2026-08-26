package memscan

import "strings"

// ProcRegion is one line of /proc/[pid]/maps.
type ProcRegion struct {
	Perms string // e.g. "rwxp"
	Path  string // empty for anonymous mappings
}

// ParseProcMaps tolerates blank/garbled lines (kernel races mid-read).
func ParseProcMaps(content string) []ProcRegion {
	var out []ProcRegion
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.SplitN(line, " ", 6)
		if len(fields) < 2 {
			continue
		}
		r := ProcRegion{Perms: fields[1]}
		if len(fields) == 6 {
			r.Path = strings.TrimSpace(fields[5])
		}
		out = append(out, r)
	}
	return out
}

// AnonRWX reports private anonymous executable-and-writable memory —
// classic injected-code evidence when not a known JIT process.
func AnonRWX(r ProcRegion) bool {
	return strings.HasPrefix(r.Perms, "rwx") && strings.HasSuffix(r.Perms, "p") && r.Path == ""
}
