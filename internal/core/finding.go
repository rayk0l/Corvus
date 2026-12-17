// Package core defines the platform-agnostic building blocks of Corvus v3:
// the Finding model, risk levels, risk scoring, and the Scanner contract.
//
// Nothing in this package may import OS-specific code. Collectors depend on
// core; core depends on nothing but the standard library.
package core

import (
	"fmt"
	"strings"
	"time"
)

// RiskLevel mirrors legacy-python/src/scanner_core/models.py::RiskLevel.
type RiskLevel int

const (
	RiskCritical RiskLevel = iota
	RiskHigh
	RiskMedium
	RiskInfo
)

func (r RiskLevel) String() string {
	switch r {
	case RiskCritical:
		return "CRITICAL"
	case RiskHigh:
		return "HIGH"
	case RiskMedium:
		return "MEDIUM"
	default:
		return "INFO"
	}
}

// ParseRiskLevel parses a legacy risk string ("CRITICAL"|"HIGH"|"MEDIUM"|"INFO").
func ParseRiskLevel(s string) (RiskLevel, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return RiskCritical, nil
	case "HIGH":
		return RiskHigh, nil
	case "MEDIUM":
		return RiskMedium, nil
	case "INFO":
		return RiskInfo, nil
	}
	return RiskInfo, fmt.Errorf("unknown risk level %q", s)
}

// Deduction returns the score weight of this level.
// Single source of truth — must stay in sync with scoring.go.
func (r RiskLevel) Deduction() int {
	switch r {
	case RiskCritical:
		return 15
	case RiskHigh:
		return 8
	case RiskMedium:
		return 3
	default:
		return 0 // INFO is informational only
	}
}

// Finding is the single unit of scanner output.
//
// Migration notes vs. the Python dataclass:
//   - Confidence is NEW: 0-100 subjective certainty of the detection.
//     Hash IOC matches use 95+, heuristic entropy hits use 30-50.
//   - MitreID lives here, NOT on the Scanner interface: one collector can
//     emit findings spanning multiple techniques (e.g. T1027.002 + T1204.002).
type Finding struct {
	Module                     string         `json:"module"`
	Kind                       string         `json:"kind"`
	EvidenceClass              EvidenceClass  `json:"evidence_class"`
	Risk                       RiskLevel      `json:"risk"`
	Title                      string         `json:"title"`
	Description                string         `json:"description"`
	Confidence                 int            `json:"confidence"`
	Details                    map[string]any `json:"details,omitempty"`
	MitreID                    string         `json:"mitre_id,omitempty"`
	Remediation                string         `json:"remediation,omitempty"`
	RecommendedActions         []string       `json:"recommended_actions,omitempty"`
	DetectedAt                 time.Time      `json:"detected_at"`
	ObservedAt                 *time.Time     `json:"observed_at,omitempty"`
	RawObservationID           string         `json:"raw_observation_id,omitempty"`
	ProcessID                  *int32         `json:"process_id,omitempty"`
	ProcessStartTime           *time.Time     `json:"process_start_time,omitempty"`
	ProcessName                string         `json:"process_name,omitempty"`
	ExecutablePath             string         `json:"executable_path,omitempty"`
	ProcessMetadataUnavailable []string       `json:"process_metadata_unavailable,omitempty"`
}

// MarshalJSON renders the risk as its human-readable name.
func (r RiskLevel) MarshalJSON() ([]byte, error) {
	return []byte(`"` + r.String() + `"`), nil
}

// UnmarshalJSON accepts both names and integers.
func (r *RiskLevel) UnmarshalJSON(data []byte) error {
	s := strings.Trim(string(data), `"`)
	switch s {
	case "CRITICAL":
		*r = RiskCritical
	case "HIGH":
		*r = RiskHigh
	case "MEDIUM":
		*r = RiskMedium
	case "INFO":
		*r = RiskInfo
	default:
		var n int
		if _, err := fmt.Sscanf(s, "%d", &n); err == nil && n >= 0 && n <= 3 {
			*r = RiskLevel(n)
			return nil
		}
		return fmt.Errorf("unknown risk level %q", s)
	}
	return nil
}

// NewFinding returns a Finding stamped with the current UTC time.
func NewFinding(module string, risk RiskLevel, title, description string) Finding {
	evidenceClass := DefaultEvidenceClass(module)
	if risk == RiskInfo {
		// INFO findings are audit/context by default. A detector that needs a
		// stronger semantic class must opt in explicitly.
		evidenceClass = EvidenceContext
	}
	return Finding{
		Module:        module,
		Kind:          module + ".finding",
		EvidenceClass: evidenceClass,
		Risk:          risk,
		Title:         title,
		Description:   description,
		DetectedAt:    time.Now().UTC(),
	}
}

// Validate reports whether the finding meets the current producer contract:
// the shape checks of ValidateShape, plus a source locator (HasSourceLocator)
// for every class that may affect the threat assessment.
func (f Finding) Validate() error {
	missing := f.shapeProblems()
	// A finding allowed to move the verdict must be traceable to its source;
	// otherwise a responder cannot verify the evidence the verdict rests on.
	if f.EvidenceClass.AffectsThreatAssessment() && !f.HasSourceLocator() {
		missing = append(missing, fmt.Sprintf("source locator required for %s", f.EvidenceClass))
	}
	return validationError(missing)
}

// ValidateShape checks the field and identity shape only, without the source
// locator rule. It exists for reading reports produced before that rule
// (schema 3.1 baseline inputs); scanner output must pass Validate.
func (f Finding) ValidateShape() error {
	return validationError(f.shapeProblems())
}

func validationError(missing []string) error {
	if len(missing) > 0 {
		return fmt.Errorf("invalid finding: missing/invalid %s", strings.Join(missing, ", "))
	}
	return nil
}

func (f Finding) shapeProblems() []string {
	var missing []string
	if f.Module == "" {
		missing = append(missing, "module")
	}
	if f.Kind == "" {
		missing = append(missing, "kind")
	}
	if !f.EvidenceClass.Valid() {
		missing = append(missing, fmt.Sprintf("evidence_class=%q invalid", f.EvidenceClass))
	}
	if f.Title == "" {
		missing = append(missing, "title")
	}
	if f.Description == "" {
		missing = append(missing, "description")
	}
	if f.Confidence < 0 || f.Confidence > 100 {
		missing = append(missing, fmt.Sprintf("confidence=%d out of range", f.Confidence))
	}
	if f.ProcessID != nil && *f.ProcessID <= 0 {
		missing = append(missing, "process_id must be positive")
	}
	if f.ProcessStartTime != nil && f.ProcessID == nil {
		missing = append(missing, "process_start_time requires process_id")
	}
	if f.ProcessStartTime != nil && f.ProcessStartTime.IsZero() {
		missing = append(missing, "process_start_time must not be zero")
	}
	if f.ObservedAt != nil && f.ObservedAt.IsZero() {
		missing = append(missing, "observed_at must not be zero")
	}
	if f.ProcessStartTime != nil && f.ObservedAt != nil && f.ProcessStartTime.After(*f.ObservedAt) {
		missing = append(missing, "process_start_time is after observed_at")
	}
	return missing
}
