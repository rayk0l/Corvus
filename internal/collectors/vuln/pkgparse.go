// Pure package parsers for the Linux vulnerability inventory: dpkg
// status paragraphs, rpm -qa tab-separated output, Debian upstream
// version extraction and CISA KEV product-name matching. Untagged so
// they are unit-tested on every OS.
package vuln

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pkg is one installed package from dpkg or rpm.
type Pkg struct {
	Name    string
	Version string
}

// ParseDpkgStatus parses /var/lib/dpkg/status content: blank-line
// separated stanzas. Only stanzas whose Status marks the package as
// installed are returned; duplicates keep the first entry.
func ParseDpkgStatus(data []byte) []Pkg {
	var out []Pkg
	seen := map[string]bool{}
	for _, para := range splitParagraphs(string(data)) {
		var name, version, status string
		for _, line := range strings.Split(para, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue // continuation lines belong to the previous field
			}
			key, value, found := cutField(line)
			if !found {
				continue
			}
			switch key {
			case "Package":
				name = value
			case "Version":
				version = value
			case "Status":
				status = value
			}
		}
		if name == "" || version == "" || !statusInstalled(status) {
			continue
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, Pkg{Name: name, Version: version})
	}
	return out
}

// statusInstalled mirrors the plan rule "Status: containing installed"
// while excluding the explicit not-installed state (whose text would
// otherwise substring-match).
func statusInstalled(status string) bool {
	if !strings.Contains(status, "installed") {
		return false
	}
	return !strings.Contains(status, "not-installed")
}

// splitParagraphs splits on blank lines and drops trailing \r.
func splitParagraphs(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var paras []string
	for _, p := range strings.Split(s, "\n\n") {
		p = strings.TrimSpace(p)
		if p != "" {
			paras = append(paras, p)
		}
	}
	return paras
}

func cutField(line string) (key, value string, ok bool) {
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:]), true
}

// ParseRpmQA parses `rpm -qa --qf "%{NAME}\t%{VERSION}\n"` output.
// Malformed lines (missing tab or empty halves) are skipped.
func ParseRpmQA(data []byte) []Pkg {
	var out []Pkg
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		name, version, found := strings.Cut(line, "\t")
		name = strings.TrimSpace(name)
		version = strings.TrimSpace(version)
		if !found || name == "" || version == "" {
			continue
		}
		out = append(out, Pkg{Name: name, Version: version})
	}
	return out
}

// UpstreamVersion reduces a Debian-style package version to its
// upstream part: strip a numeric epoch ("^[0-9]+:") and cut at the
// LAST dash (Debian revision). RPM versions carry neither and pass
// through unchanged.
func UpstreamVersion(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i > 0 && allDigits(v[:i]) {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// KevProductMatches reports whether a KEV Product string plausibly
// refers to a package/software name: lowercased alphanumeric tokens of
// length ≥ 4 must all be substrings of the name, and at least one such
// token must exist. Presence-based by design — KEV carries no versions,
// short tokens are too noisy to require.
func KevProductMatches(product, name string) bool {
	if strings.TrimSpace(product) == "" {
		return false
	}
	lowerName := strings.ToLower(name)
	matched := 0
	for _, tok := range alphaNumTokens(strings.ToLower(product)) {
		if utf8.RuneCountInString(tok) < 4 {
			continue // significant tokens only
		}
		if !strings.Contains(lowerName, tok) {
			return false
		}
		matched++
	}
	return matched > 0
}

func alphaNumTokens(s string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out = append(out, b.String())
			b.Reset()
		}
	}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}
