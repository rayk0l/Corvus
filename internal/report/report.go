// Package report holds the shared scan report model and its two
// output formats: machine-readable JSON and the standalone HTML
// dashboard (dark theme, zero external dependencies — fully offline).
package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/sigpack"
)

// Report is the top-level scan document written next to corvus.exe.
type Report struct {
	SchemaVersion          string         `json:"schema_version"`
	ScanID                 string         `json:"scan_id"`
	Scanner                string         `json:"scanner"`
	Version                string         `json:"version"`
	BuildCommit            string         `json:"build_commit,omitempty"`
	GOOS                   string         `json:"goos"`
	GOARCH                 string         `json:"goarch"`
	Hostname               string         `json:"hostname"`
	Profile                string         `json:"profile"`
	Privilege              string         `json:"privilege"`
	ScanTime               time.Time      `json:"scan_time"`
	Duration               float64        `json:"duration_seconds"`
	Verdict                core.Verdict   `json:"verdict"`
	Coverage               float64        `json:"coverage_percent"`
	ScanScope              core.ScanScope `json:"scan_scope"`
	Complete               bool           `json:"complete"`
	ExecutionStatus        string         `json:"execution_status,omitempty"` // finished, stopped, or unfinished checkpoint; independent of assessment coverage
	Cancelled              bool           `json:"cancelled,omitempty"`
	TimedOut               bool           `json:"timed_out,omitempty"`
	StopReason             string         `json:"stop_reason,omitempty"`
	ResourceThrottleEvents int            `json:"resource_throttle_events,omitempty"`
	SensitiveEvidence      bool           `json:"sensitive_evidence_included"`
	ContentPack            sigpack.Info   `json:"content_pack"`
	Collectors             []core.Result  `json:"collectors"`
	Findings               []core.Finding `json:"findings"`

	// Deprecated in v2; retained outside JSON so local helper programs still compile.
	RiskScore int `json:"-"`
}

// New returns an empty report with sane defaults.
func New(version, goos, hostname string) *Report {
	return &Report{
		SchemaVersion: "3.4",
		Scanner:       "corvus",
		Version:       version,
		GOOS:          goos,
		Hostname:      hostname,
		ScanTime:      time.Now().UTC(),
		Verdict:       core.VerdictLimitedVisibility,
		Collectors:    []core.Result{},
		Findings:      []core.Finding{},
	}
}

// WriteJSON serialises the report indented for diff-friendliness.
func (r *Report) WriteJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

func writeAtomic(path string, data []byte) error {
	dir := dirOf(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".corvus-report-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, filepath.Clean(path))
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' || p[i] == '\\' {
			return p[:i]
		}
	}
	return "."
}
