// Package report holds the shared scan report model and its two
// output formats: machine-readable JSON and the standalone HTML
// dashboard (dark theme, zero external dependencies — fully offline).
package report

import (
	"encoding/json"
	"os"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

// Report is the top-level scan document written next to corvus.exe.
type Report struct {
	Scanner   string         `json:"scanner"`
	Version   string         `json:"version,omitempty"`
	GOOS      string         `json:"goos"`
	Hostname  string         `json:"hostname"`
	ScanTime  time.Time      `json:"scan_time"`
	Duration  float64        `json:"duration_seconds"`
	RiskScore int            `json:"risk_score"`
	Findings  []core.Finding `json:"findings"`
}

// New returns an empty report with sane defaults.
func New(version, goos, hostname string) *Report {
	return &Report{
		Scanner:  "corvus",
		Version:  version,
		GOOS:     goos,
		Hostname: hostname,
		ScanTime: time.Now().UTC(),
		Findings: []core.Finding{},
	}
}

// WriteJSON serialises the report indented for diff-friendliness.
func (r *Report) WriteJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[:i]
		}
	}
	return "."
}
