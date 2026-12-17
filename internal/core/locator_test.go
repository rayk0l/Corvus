package core

import (
	"errors"
	"strings"
	"testing"
)

func locatorTestFinding(class EvidenceClass) Finding {
	f := NewFinding("file_scanner", RiskHigh, "title", "description")
	f.EvidenceClass = class
	f.Confidence = 80
	return f
}

func TestValidateRequiresLocatorForAssessmentClasses(t *testing.T) {
	for _, class := range []EvidenceClass{EvidenceConfirmedIndicator, EvidenceMaliciousBehavior, EvidenceForensicTrace} {
		err := locatorTestFinding(class).Validate()
		if err == nil || !strings.Contains(err.Error(), "source locator required") {
			t.Fatalf("%s without locator: err = %v", class, err)
		}
	}
}

func TestValidateDoesNotRequireLocatorForSupportingClasses(t *testing.T) {
	for _, class := range []EvidenceClass{EvidenceAnomaly, EvidenceExposure, EvidencePosture, EvidenceContext} {
		if err := locatorTestFinding(class).Validate(); err != nil {
			t.Fatalf("%s without locator should stay valid: %v", class, err)
		}
	}
}

func TestHasSourceLocatorAcceptsEachLocatorForm(t *testing.T) {
	pid := int32(42)
	cases := map[string]func(*Finding){
		"path":               func(f *Finding) { f.Details = map[string]any{LocatorPath: `C:\x.exe`} },
		"paths":              func(f *Finding) { f.Details = map[string]any{LocatorPaths: []string{"/tmp/a"}} },
		"sha256":             func(f *Finding) { f.Details = map[string]any{LocatorSHA256: "ab"} },
		"registry_key":       func(f *Finding) { f.Details = map[string]any{LocatorRegistryKey: `HKLM\SOFTWARE\X`} },
		"thumbprint":         func(f *Finding) { f.Details = map[string]any{LocatorThumbprint: "AA"} },
		"source_log":         func(f *Finding) { f.Details = map[string]any{LocatorSourceLog: "/var/log/auth.log"} },
		"raw_observation_id": func(f *Finding) { f.RawObservationID = "Security:4625:7" },
		"executable_path":    func(f *Finding) { f.ExecutablePath = "/usr/bin/x" },
		"process_id":         func(f *Finding) { f.ProcessID = &pid },
	}
	for name, apply := range cases {
		f := locatorTestFinding(EvidenceForensicTrace)
		apply(&f)
		if !f.HasSourceLocator() {
			t.Fatalf("%s not accepted as locator", name)
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestHasSourceLocatorRejectsBlankAndNonLocatorValues(t *testing.T) {
	f := locatorTestFinding(EvidenceForensicTrace)
	f.Details = map[string]any{
		LocatorPath:   "  ",
		LocatorPaths:  []string{""},
		LocatorSHA256: 123, // wrong type
		"ip":          "203.0.113.7",
	}
	f.RawObservationID = " "
	if f.HasSourceLocator() {
		t.Fatal("blank or non-locator values must not count as a source locator")
	}
}

func TestDropInvalidFindingsMarksSuccessfulCollectorPartial(t *testing.T) {
	valid := locatorTestFinding(EvidenceAnomaly)
	invalid := locatorTestFinding(EvidenceForensicTrace)
	res := Result{Scanner: "file_scanner", Status: StatusSuccess, Findings: []Finding{valid, invalid}}

	if dropped := res.DropInvalidFindings(); dropped != 1 {
		t.Fatalf("dropped = %d", dropped)
	}
	if res.Status != StatusPartial || res.AssessmentCoverageSufficient {
		t.Fatalf("status = %s sufficient = %v", res.Status, res.AssessmentCoverageSufficient)
	}
	if !errors.Is(res.Err, ErrPartialCoverage) || res.Error == "" {
		t.Fatalf("err = %v error = %q", res.Err, res.Error)
	}
	if res.FindingCount != 1 || len(res.Findings) != 1 || len(res.Warnings) != 1 {
		t.Fatalf("findings=%d count=%d warnings=%v", len(res.Findings), res.FindingCount, res.Warnings)
	}
}

func TestDropInvalidFindingsRevokesPartialSufficiency(t *testing.T) {
	res := Result{Status: StatusPartial, AssessmentCoverageSufficient: true,
		Err: NewPartialCoverageError(true, "measured gap"), Findings: []Finding{locatorTestFinding(EvidenceForensicTrace)}}
	res.DropInvalidFindings()
	if res.Status != StatusPartial || res.AssessmentCoverageSufficient {
		t.Fatalf("status = %s sufficient = %v", res.Status, res.AssessmentCoverageSufficient)
	}
}

func TestDropInvalidFindingsLeavesCleanAndFailedResultsAlone(t *testing.T) {
	clean := Result{Status: StatusSuccess, Findings: []Finding{locatorTestFinding(EvidenceAnomaly)}}
	if clean.DropInvalidFindings() != 0 || clean.Status != StatusSuccess || clean.Err != nil {
		t.Fatalf("clean result changed: %+v", clean)
	}
	failed := Result{Status: StatusFailed, Err: errors.New("boom"), Findings: []Finding{locatorTestFinding(EvidenceForensicTrace)}}
	failed.DropInvalidFindings()
	if failed.Status != StatusFailed || len(failed.Findings) != 0 {
		t.Fatalf("failed result = %+v", failed)
	}
}

func TestValidateShapeSkipsOnlyTheLocatorRule(t *testing.T) {
	legacy := locatorTestFinding(EvidenceForensicTrace)
	if err := legacy.ValidateShape(); err != nil {
		t.Fatalf("schema 3.1 shaped finding rejected: %v", err)
	}
	if legacy.Validate() == nil {
		t.Fatal("Validate must still require a locator")
	}
	broken := locatorTestFinding(EvidenceForensicTrace)
	broken.Title = ""
	if broken.ValidateShape() == nil {
		t.Fatal("ValidateShape must keep the shape checks")
	}
}
