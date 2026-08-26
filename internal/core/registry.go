package core

import (
	"context"
	"fmt"
	"sort"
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
	Scanner  string
	Findings []Finding
	Duration float64 // seconds
	Err      error
}

// Run executes a single scanner with panic recovery, mirroring the
// legacy orchestrator's "log and continue" behaviour.
func Run(ctx context.Context, s Scanner, cfg *Config) (res Result) {
	res.Scanner = s.Name()
	if cfg.SkipHeavy && s.Heavy() {
		return res
	}
	if !cfg.IsModuleEnabled(s.Name()) {
		return res
	}
	defer func() {
		if r := recover(); r != nil {
			res.Err = fmt.Errorf("panic in %s: %v", s.Name(), r)
		}
	}()
	findings, err := s.Scan(ctx, cfg)
	res.Findings = findings
	res.Err = err
	return res
}

// SortFindings orders findings CRITICAL → INFO, then by module and title,
// giving reports a deterministic layout across platforms.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].Risk != fs[j].Risk {
			return fs[i].Risk < fs[j].Risk
		}
		if fs[i].Module != fs[j].Module {
			return fs[i].Module < fs[j].Module
		}
		return fs[i].Title < fs[j].Title
	})
}
