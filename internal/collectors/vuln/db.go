// Package vuln implements offline CVE matching: installed-software
// enumeration against the bundled CVE database. Port of legacy
// vulnerability_scanner.py.
//
// This file holds the platform-independent core: DB loading, version
// parsing and comparison. Per-OS inventory + Scan live in
// scanner_windows.go / scanner_linux.go / scanner_stub.go.
package vuln

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type cveEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	CVSS        float64
	AffectedVer string `json:"affected"`
	Description string `json:"description"`
	KBFix       string `json:"kb_fix"`
	Pattern     string `json:"pattern,omitempty"`
}

type softwareGroup struct {
	Software string     `json:"software"`
	Pattern  string     `json:"pattern"`
	CVEs     []cveEntry `json:"cves"`
}

type cveDB struct {
	Version string          `json:"version"`
	Entries []softwareGroup `json:"entries"`
}

// The legacy matcher is intentionally gated off: it cannot safely interpret
// CISA KEV product presence as proof that an installed version is vulnerable.
const vulnerabilityEngineEnabled = false

// loadCVEs reads the sigpack CVE database.
func loadCVEs(baseDir string) *cveDB {
	if baseDir == "" {
		return &cveDB{}
	}
	for _, rel := range []string{
		filepath.Join("tp", "cve_database.json"),
		"cve_database.json",
	} {
		data, err := os.ReadFile(filepath.Join(baseDir, rel))
		if err != nil {
			continue
		}
		var db cveDB
		if json.Unmarshal(data, &db) == nil {
			return &db
		}
		break
	}
	return &cveDB{}
}

type software struct {
	Name    string
	Version string
}

var versionRe = regexp.MustCompile(`(\d+(?:\.\d+)*)`)

func parseVersion(s string) []int {
	m := versionRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	var out []int
	for _, part := range strings.Split(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return out
		}
		out = append(out, n)
	}
	return out
}

func versionLT(installed, threshold string) bool {
	a, b := parseVersion(installed), parseVersion(threshold)
	if len(a) == 0 || len(b) == 0 {
		return false // unparsable side → assume patched (no false alarm)
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return av < bv
		}
	}
	return false // equal → assume patched
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
