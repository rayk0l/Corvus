package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync/atomic"
	"time"
)

// Config is the minimal runtime configuration passed to every scanner.
// It grows as phases land (sigpack paths, profiles, exclusions...).
type Config struct {
	OutputDir            string
	Modules              map[string]bool // nil = all enabled
	SkipHeavy            bool            // internal diagnostic pacing only; not a CLI scan mode
	LowImpact            bool            // --low: gentle pacing, idle priority
	SigpackDir           string          // path to sigpack/ (IOC + YARA + FP lists)
	YARAExecutableSHA256 string          // build-pinned native sidecar identity
	MaxFileMB            int
	EnableCommunityYARA  bool // --enable-community-yara: load tp/yara/community/
	Profile              string
	FullDisk             bool
	IncludeSensitive     bool
	UserProfiles         []UserProfile // Windows inventory; nil outside Windows or direct collector tests
	FileRoots            []string      // preflight-verified local fixed drive roots on Windows
	FileWorkers          *atomic.Int32 // current file worker ceiling, adjusted by resource guard
	FileProgress         func(FileProgress)
}

// FileProgress reports measured work in a phase. Percentages are meaningful
// only after discovery fixes the analysis total.
type FileProgress struct {
	Phase      string
	Completed  int
	Total      int
	Discovered int
}

type UserProfile struct {
	SID            string
	Path           string
	NotPresent     bool // ProfileList entry has no local directory or loaded hive.
	Accessible     bool
	HivePath       string
	HiveLoaded     bool
	HiveAccessible bool
	// PathNotAccessed records why Path and HivePath were not opened, for
	// example a ProfileImagePath that names a network share.
	PathNotAccessed string
}

type ScopeCounts struct {
	Discovered  int `json:"discovered"`
	Attempted   int `json:"attempted"`
	Unavailable int `json:"unavailable"`
	NotPresent  int `json:"not_present,omitempty"`
}

// ScanScope counts resources, independently of collector completion.
type ScanScope struct {
	Profiles           ScopeCounts    `json:"profiles"`
	Hives              ScopeCounts    `json:"hives"`
	FileRoots          ScopeCounts    `json:"file_roots"`
	FileRootPolicy     string         `json:"file_root_policy,omitempty"`
	FileRootExclusions map[string]int `json:"file_root_exclusions,omitempty"`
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

type MetricsScanner interface {
	Scanner
	ScanWithMetrics(ctx context.Context, cfg *Config) ([]Finding, *CollectorMetrics, error)
}

// Result wraps one scanner's outcome for reporting and timing.
type Result struct {
	Scanner                      string            `json:"scanner"`
	Status                       ScannerStatus     `json:"status"`
	Required                     bool              `json:"required"`
	StartedAt                    time.Time         `json:"started_at"`
	Duration                     float64           `json:"duration_seconds"`
	ItemsExamined                int               `json:"items_examined,omitempty"`
	Warnings                     []string          `json:"warnings,omitempty"`
	Error                        string            `json:"error,omitempty"`
	AssessmentCoverageSufficient bool              `json:"-"`
	Metrics                      *CollectorMetrics `json:"metrics,omitempty"`
	FindingCount                 int               `json:"finding_count"`
	Findings                     []Finding         `json:"-"`
	Err                          error             `json:"-"`
}

// DropInvalidFindings removes findings that fail Validate, records why in
// Warnings, and returns how many were dropped. Dropped evidence is a coverage
// gap: a successful collector becomes partial, and a partial collector can no
// longer claim sufficient assessment coverage. Failed, unsupported and
// skipped results keep their status.
func (r *Result) DropInvalidFindings() int {
	valid := make([]Finding, 0, len(r.Findings))
	dropped := 0
	for _, finding := range r.Findings {
		if err := finding.Validate(); err != nil {
			r.Warnings = append(r.Warnings, err.Error())
			dropped++
			continue
		}
		valid = append(valid, finding)
	}
	r.Findings = valid
	r.FindingCount = len(valid)
	if dropped == 0 {
		return 0
	}
	switch r.Status {
	case StatusSuccess, StatusPartial:
		gap := NewPartialCoverageError(false, "%d invalid finding(s) dropped by validation", dropped)
		r.Status = StatusPartial
		r.AssessmentCoverageSufficient = false
		r.Err = errors.Join(r.Err, gap)
		r.Error = r.Err.Error()
	}
	return dropped
}

type resultJSON Result

func (r Result) MarshalJSON() ([]byte, error) {
	var assessmentCoverageSufficient *bool
	if r.Status == StatusPartial {
		value := r.AssessmentCoverageSufficient
		assessmentCoverageSufficient = &value
	}
	return json.Marshal(struct {
		resultJSON
		AssessmentCoverageSufficient *bool `json:"assessment_coverage_sufficient,omitempty"`
	}{
		resultJSON:                   resultJSON(r),
		AssessmentCoverageSufficient: assessmentCoverageSufficient,
	})
}

func (r *Result) UnmarshalJSON(data []byte) error {
	decoded := struct {
		resultJSON
		AssessmentCoverageSufficient *bool `json:"assessment_coverage_sufficient"`
	}{}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*r = Result(decoded.resultJSON)
	if decoded.AssessmentCoverageSufficient != nil {
		r.AssessmentCoverageSufficient = *decoded.AssessmentCoverageSufficient
	}
	return nil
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

type partialCoverageError struct {
	message                      string
	assessmentCoverageSufficient bool
}

func (e partialCoverageError) Error() string { return e.message }
func (e partialCoverageError) Unwrap() error { return ErrPartialCoverage }

func (e partialCoverageError) AssessmentCoverageSufficient() bool {
	return e.assessmentCoverageSufficient
}

// NewPartialCoverageError records a measured partial result. Callers must set
// assessmentCoverageSufficient only when the remaining gap is known not to
// materially limit threat assessment; false is the fail-safe default.
func NewPartialCoverageError(assessmentCoverageSufficient bool, format string, args ...any) error {
	return partialCoverageError{
		message:                      fmt.Sprintf("%s: %s", ErrPartialCoverage, fmt.Sprintf(format, args...)),
		assessmentCoverageSufficient: assessmentCoverageSufficient,
	}
}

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
	var findings []Finding
	var err error
	if measured, ok := s.(MetricsScanner); ok {
		findings, res.Metrics, err = measured.ScanWithMetrics(ctx, cfg)
		if res.Metrics != nil && res.Metrics.FileScan != nil {
			res.ItemsExamined = res.Metrics.FileScan.FilesAnalysisAttempted
		}
	} else {
		findings, err = s.Scan(ctx, cfg)
	}
	if contextErr := ctx.Err(); contextErr != nil {
		if err == nil {
			err = contextErr
		} else if !errors.Is(err, contextErr) {
			err = errors.Join(err, contextErr)
		}
	}
	res.Findings = findings
	res.FindingCount = len(findings)
	res.Err = err
	if err != nil {
		res.Error = err.Error()
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			res.Status = StatusFailed
		case errors.Is(err, ErrUnsupported):
			res.Status = StatusUnsupported
		case errors.Is(err, ErrPartialCoverage):
			res.Status = StatusPartial
			var measured interface{ AssessmentCoverageSufficient() bool }
			if errors.As(err, &measured) {
				res.AssessmentCoverageSufficient = measured.AssessmentCoverageSufficient()
			}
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
