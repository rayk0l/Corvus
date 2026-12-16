package core

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type registryTestScanner struct {
	findings []Finding
	err      error
}

type registryMetricsScanner struct{}

type registryCancelScanner struct {
	cancel  context.CancelFunc
	finding Finding
}

func (s registryCancelScanner) Name() string { return "cancel_scanner" }
func (s registryCancelScanner) Heavy() bool  { return false }
func (s registryCancelScanner) Scan(context.Context, *Config) ([]Finding, error) {
	s.cancel()
	return []Finding{s.finding}, nil
}

func (registryMetricsScanner) Name() string { return "metrics_scanner" }
func (registryMetricsScanner) Heavy() bool  { return false }
func (registryMetricsScanner) Scan(context.Context, *Config) ([]Finding, error) {
	panic("Run must use ScanWithMetrics for metrics scanners")
}
func (registryMetricsScanner) ScanWithMetrics(context.Context, *Config) ([]Finding, *CollectorMetrics, error) {
	return nil, &CollectorMetrics{FileScan: &FileScanMetrics{
		FilesDiscovered: 3,
		FilesConsidered: 2,
		FilesHashed:     1,
		YARARulesLoaded: 7,
	}}, ErrPartialCoverage
}

func TestResultSerializesAssessmentSufficiencyOnlyForPartialStatus(t *testing.T) {
	for _, tc := range []struct {
		name       string
		result     Result
		wantMarker string
	}{
		{name: "sufficient partial", result: Result{Status: StatusPartial, AssessmentCoverageSufficient: true}, wantMarker: `"assessment_coverage_sufficient":true`},
		{name: "limiting partial", result: Result{Status: StatusPartial}, wantMarker: `"assessment_coverage_sufficient":false`},
		{name: "success omits field", result: Result{Status: StatusSuccess}},
		{name: "unsupported omits field", result: Result{Status: StatusUnsupported}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.result)
			if err != nil {
				t.Fatal(err)
			}
			contains := strings.Contains(string(raw), `"assessment_coverage_sufficient"`)
			if tc.wantMarker == "" && contains {
				t.Fatalf("irrelevant field serialized: %s", raw)
			}
			if tc.wantMarker != "" && !strings.Contains(string(raw), tc.wantMarker) {
				t.Fatalf("serialized result %s missing %s", raw, tc.wantMarker)
			}
		})
	}
}

func TestResultRoundTripPreservesPartialAssessment(t *testing.T) {
	original := Result{Scanner: "process_scanner", Required: true, Status: StatusPartial, AssessmentCoverageSufficient: true}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var restored Result
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	assessment := Assess([]Result{restored}, true, false)
	if assessment.Verdict != VerdictNoIndicators || assessment.Complete {
		t.Fatalf("round-trip assessment=%+v restored=%+v", assessment, restored)
	}
}

func TestLegacyPartialWithoutAssessmentFieldFailsSafe(t *testing.T) {
	var restored Result
	if err := json.Unmarshal([]byte(`{"scanner":"process_scanner","required":true,"status":"partial"}`), &restored); err != nil {
		t.Fatal(err)
	}
	assessment := Assess([]Result{restored}, true, false)
	if assessment.Verdict != VerdictLimitedVisibility {
		t.Fatalf("legacy partial assessment=%+v", assessment)
	}
}

func (registryTestScanner) Name() string { return "registry_test_scanner" }
func (registryTestScanner) Heavy() bool  { return false }
func (s registryTestScanner) Scan(context.Context, *Config) ([]Finding, error) {
	return s.findings, s.err
}

func TestRunClassifiesExplicitPartialCoverageWithoutFindings(t *testing.T) {
	result := Run(context.Background(), registryTestScanner{err: ErrPartialCoverage}, &Config{})
	if result.Status != StatusPartial || !errors.Is(result.Err, ErrPartialCoverage) {
		t.Fatalf("partial coverage result = %+v", result)
	}

	result = Run(context.Background(), registryTestScanner{err: errors.New("collector failed")}, &Config{})
	if result.Status != StatusFailed {
		t.Fatalf("ordinary empty error result status = %s, want %s", result.Status, StatusFailed)
	}
}

func TestRunDoesNotCallDisabledCollectorUnsupported(t *testing.T) {
	result := Run(context.Background(), registryTestScanner{err: ErrDisabled}, &Config{})
	if result.Status != StatusFailed {
		t.Fatalf("disabled collector status = %s, want failed", result.Status)
	}
}

func TestRunClassifiesTimeoutAsFailureEvenWithPartialFindings(t *testing.T) {
	finding := NewFinding("registry_test_scanner", RiskInfo, "Observed before timeout", "Partial observation.")
	result := Run(context.Background(), registryTestScanner{
		findings: []Finding{finding},
		err:      context.DeadlineExceeded,
	}, &Config{})
	if result.Status != StatusFailed {
		t.Fatalf("timed-out result status = %s, want %s", result.Status, StatusFailed)
	}
	if result.FindingCount != 1 {
		t.Fatalf("timed-out result lost partial findings: %+v", result)
	}
}

func TestRunRejectsSilentCancellationButPreservesFindings(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	finding := NewFinding("cancel_scanner", RiskInfo, "Observed before cancellation", "Partial observation.")
	result := Run(ctx, registryCancelScanner{cancel: cancel, finding: finding}, &Config{})
	if result.Status != StatusFailed || !errors.Is(result.Err, context.Canceled) || result.FindingCount != 1 {
		t.Fatalf("silent cancellation result = %+v", result)
	}
	assessment := Assess([]Result{{Scanner: result.Scanner, Required: true, Status: result.Status}}, true, false)
	if assessment.Complete || assessment.Verdict != VerdictLimitedVisibility {
		t.Fatalf("cancelled collector assessment = %+v", assessment)
	}
}

func TestRunRejectsSuccessFromPreCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := Run(ctx, registryTestScanner{}, &Config{})
	if result.Status != StatusFailed || !errors.Is(result.Err, context.Canceled) {
		t.Fatalf("pre-cancelled result = %+v", result)
	}
}

func TestRunPreservesCollectorMetricsOnPartialResult(t *testing.T) {
	result := Run(context.Background(), registryMetricsScanner{}, &Config{})
	if result.Status != StatusPartial || result.Metrics == nil || result.Metrics.FileScan == nil {
		t.Fatalf("metrics result = %+v", result)
	}
	metrics := result.Metrics.FileScan
	if metrics.FilesDiscovered != 3 || metrics.FilesConsidered != 2 || metrics.FilesHashed != 1 || metrics.YARARulesLoaded != 7 {
		t.Fatalf("file metrics changed: %+v", metrics)
	}
}
