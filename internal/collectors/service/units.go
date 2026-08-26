package service

import (
	"regexp"
	"strings"
)

// UnitExec is one Exec* directive from a [Service] section.
type UnitExec struct{ Directive, Value string }

// SystemdUnit holds the audit-relevant fields of a unit file.
type SystemdUnit struct {
	Name       string
	WorkingDir string
	Execs      []UnitExec
}

// ParseSystemdUnit is section-aware; last occurrence wins; comments (#, ;)
// skipped; values kept verbatim.
func ParseSystemdUnit(name, content string) SystemdUnit {
	u := SystemdUnit{Name: name}
	section := ""
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if section != "[Service]" {
			continue
		}
		switch k {
		case "ExecStart", "ExecStartPre", "ExecStartPost":
			u.Execs = append(u.Execs, UnitExec{Directive: k, Value: v})
		case "WorkingDirectory":
			u.WorkingDir = v
		}
	}
	return u
}

var systemdLolBins = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)\b(bash|sh|dash|zsh)\s+-c\b`), "shell -c execution"},
	{regexp.MustCompile(`(?i)\bpython[0-9.]*\s+-c\b`), "python -c execution"},
	{regexp.MustCompile(`(?i)\bperl\s+-e\b`), "perl -e execution"},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(ba)?sh\b`), "download piped to shell"},
	{regexp.MustCompile(`(?i)\bnc(\.traditional)?\s+-e\b`), "netcat backconnect"},
}

func suspiciousExecReason(v string) string {
	for _, p := range systemdLolBins {
		if p.re.MatchString(v) {
			return p.desc
		}
	}
	return ""
}

func shadyPath(p string) bool {
	l := strings.ToLower(p)
	for _, frag := range []string{"/tmp/", "/dev/shm", "/var/tmp", "/home/", "/root/"} {
		if strings.Contains(l, frag) {
			return true
		}
	}
	return false
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
