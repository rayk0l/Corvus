package core

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Config is the minimal runtime configuration passed to every scanner.
// It grows as phases land (sigpack paths, profiles, exclusions...).
type Config struct {
	OutputDir           string
	Modules             map[string]bool // nil = all enabled
	SkipHeavy           bool            // --quick profile
	LowImpact           bool            // --low: gentle pacing, idle priority
	SigpackDir          string          // path to sigpack/ (IOC + YARA + FP lists)
	MaxFileMB           int
	EnableCommunityYARA bool // --enable-community-yara: load tp/yara/community/
	Profile             string
	DeepScan            bool
	IncludeSensitive    bool
}

// IsModuleEnabled reports whether a named module should run.
// When Modules is set it acts as a WHITELIST (only listed names run).
func (c *Config) IsModuleEnabled(name string) bool {
	if c.Modules == nil {
		return true
	}
	enabled, listed := c.Modules[name]
	if !listed {
		return false
	}
	return enabled
}

// Scanner is the contract every collector implements.
//
// Design rules:
//   - NO MitreID() method — techniques belong on each Finding.
//   - Heavy() marks I/O-intensive scanners skipped by quick profiles,
//     replacing legacy-python's HEAVY_MODULES side-set.
//   - Scan MUST honour ctx cancellation and return partial findings with
//     an error rather than panicking; the runner degrades gracefully.
type Scanner interface {
	Name() string
	Heavy() bool
	Scan(ctx context.Context, cfg *Config) ([]Finding, error)
}

// Result wraps one scanner's outcome for reporting and timing.
type Result struct {
	Scanner       string        `json:"scanner"`
	Status        ScannerStatus `json:"status"`
	Required      bool          `json:"required"`
	StartedAt     time.Time     `json:"started_at"`
	Duration      float64       `json:"duration_seconds"`
	ItemsExamined int           `json:"items_examined,omitempty"`
	Warnings      []string      `json:"warnings,omitempty"`
	Error         string        `json:"error,omitempty"`
	FindingCount  int           `json:"finding_count"`
	Findings      []Finding     `json:"-"`
	Err           error         `json:"-"`
}

// ScannerStatus distinguishes a clean collector from one that could not run.
// A security report must never collapse failed/unsupported work into zero findings.
type ScannerStatus string

const (
	StatusSuccess     ScannerStatus = "success"
	StatusPartial     ScannerStatus = "partial"
	StatusFailed      ScannerStatus = "failed"
	StatusUnsupported ScannerStatus = "unsupported"
	StatusSkipped     ScannerStatus = "skipped"
)

var (
	ErrUnsupported     = errors.New("collector unsupported on this platform")
	ErrDisabled        = errors.New("collector disabled")
	ErrPartialCoverage = errors.New("collector completed with partial coverage")
)

// Run executes a single scanner with panic recovery, mirroring the
// legacy orchestrator's "log and continue" behaviour.
func Run(ctx context.Context, s Scanner, cfg *Config) (res Result) {
	res.Scanner = s.Name()
	res.StartedAt = time.Now().UTC()
	res.Status = StatusSuccess
	defer func() { res.Duration = time.Since(res.StartedAt).Seconds() }()
	if cfg.SkipHeavy && s.Heavy() {
		res.Status = StatusSkipped
		return res
	}
	if !cfg.IsModuleEnabled(s.Name()) {
		res.Status = StatusSkipped
		return res
	}
	defer func() {
		if r := recover(); r != nil {
			res.Err = fmt.Errorf("panic in %s: %v", s.Name(), r)
			res.Error = res.Err.Error()
			res.Status = StatusFailed
		}
	}()
	findings, err := s.Scan(ctx, cfg)
	res.Findings = findings
	res.FindingCount = len(findings)
	res.Err = err
	if err != nil {
		res.Error = err.Error()
		switch {
		case errors.Is(err, ErrUnsupported), errors.Is(err, ErrDisabled):
			res.Status = StatusUnsupported
		case errors.Is(err, ErrPartialCoverage):
			res.Status = StatusPartial
		case len(findings) > 0:
			res.Status = StatusPartial
		default:
			res.Status = StatusFailed
		}
	}
	return res
}

// SortFindings orders findings by evidence class, then CRITICAL to INFO,
// module, and title, giving reports a deterministic layout across platforms.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if evidencePriority(fs[i].EvidenceClass) != evidencePriority(fs[j].EvidenceClass) {
			return evidencePriority(fs[i].EvidenceClass) < evidencePriority(fs[j].EvidenceClass)
		}
		if fs[i].Risk != fs[j].Risk {
			return fs[i].Risk < fs[j].Risk
		}
		if fs[i].Module != fs[j].Module {
			return fs[i].Module < fs[j].Module
		}
		return fs[i].Title < fs[j].Title
	})
}
