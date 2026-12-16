// Package persistence implements autostart/persistence detection.
//
// Platform split follows the collector-layer pattern:
//
//	scanner.go   — shared Scanner impl + pattern engine (all OSes)
//	windows.go   //go:build windows  — Run keys (registry) + Startup folders
//	linux.go     //go:build linux    — cron, systemd user units, rc.local
//	darwin.go    //go:build darwin   — LaunchAgents/LaunchDaemons plists
package persistence

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "persistence_scanner"

type entryPattern struct {
	re          *regexp.Regexp
	description string
	risk        core.RiskLevel
	mitre       string
}

var entryPatterns = []entryPattern{
	{re: regexp.MustCompile(`(?i)-enc\b|frombase64string`), description: "Encoded command", risk: core.RiskHigh, mitre: "T1059.001"},
	{re: regexp.MustCompile(`(?i)\bIEX\b|invoke-expression`), description: "Invoke-Expression", risk: core.RiskHigh, mitre: "T1059.001"},
	{re: regexp.MustCompile(`(?i)downloadstring|downloadfile|invoke-webrequest`), description: "Network retrieval method reference", risk: core.RiskHigh, mitre: "T1105"},
	{re: regexp.MustCompile(`(?i)\bbitsadmin\b`), description: "BitsAdmin transfer", risk: core.RiskHigh, mitre: "T1197"},
	{re: regexp.MustCompile(`(?i)certutil\s.*-urlcache`), description: "Certutil -urlcache syntax", risk: core.RiskHigh, mitre: "T1105"},
	{re: regexp.MustCompile(`(?i)(curl|wget)\s+https?://.*\|\s*(ba)?sh`), description: "curl/wget pipe to shell", risk: core.RiskCritical, mitre: "T1059.004"},
	{re: regexp.MustCompile(`(?i)/tmp/|\\temp\\|%TEMP%`), description: "Temp path reference", risk: core.RiskMedium, mitre: "T1547.001"},
}

type rawEntry struct {
	source string // where it was found ("HKCU Run", "/etc/cron.d/backup", ...)
	name   string // value name / file name
	value  string // command or path content
}

func analyseEntries(ctx context.Context, entries []rawEntry, includeSensitive bool) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	for _, e := range entries {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}
		}
		v := strings.TrimSpace(e.value)
		if v == "" {
			continue
		}
		for _, p := range entryPatterns {
			if !p.re.MatchString(v) {
				continue
			}
			f := core.NewFinding(moduleName, p.risk,
				fmt.Sprintf("Suspicious persistence: %s — %s", p.description, e.name),
				fmt.Sprintf("Persistence entry in %s matches '%s'.", e.source, p.description))
			f.Kind = "persistence.suspicious"
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 75
			f.Details = map[string]any{
				"source":  e.source,
				"name":    e.name,
				"pattern": p.description,
			}
			if includeSensitive {
				f.Details["value"] = truncate(v, 500)
			}
			f.MitreID = p.mitre
			f.Remediation = fmt.Sprintf("Preserve and verify the persistence entry in %s, including its owner, command provenance, and administrator intent.", e.source)
			findings = append(findings, f)
			break // one finding per entry — first (strongest listed) wins
		}
	}
	return findings, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	entries, err := platformEntries(cfg)
	findings, analyseErr := analyseEntries(ctx, entries, cfg.IncludeSensitive)
	return findings, errors.Join(err, analyseErr)
}
