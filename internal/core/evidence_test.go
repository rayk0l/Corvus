package core

import (
	"encoding/json"
	"testing"
)

func TestDefaultEvidenceClassSeparatesThreatFromSupportingObservations(t *testing.T) {
	cases := map[string]EvidenceClass{
		"process_scanner":           EvidenceMaliciousBehavior,
		"prefetch_scanner":          EvidenceForensicTrace,
		"attack_vector_scanner":     EvidenceAnomaly,
		"credential_scanner":        EvidenceExposure,
		"port_scanner":              EvidenceExposure,
		"certificate_store_scanner": EvidencePosture,
		"usb_scanner":               EvidenceContext,
	}
	for module, want := range cases {
		if got := DefaultEvidenceClass(module); got != want {
			t.Errorf("DefaultEvidenceClass(%q)=%s want %s", module, got, want)
		}
	}

	if got := DefaultEvidenceClass("security_config_scanner"); got != EvidencePosture {
		t.Fatalf("security config class = %s, want %s", got, EvidencePosture)
	}
}

func TestNewFindingUnknownModuleDefaultsToAnomaly(t *testing.T) {
	f := NewFinding("unknown_scanner", RiskHigh, "unknown", "unknown module")
	if f.EvidenceClass != EvidenceAnomaly {
		t.Fatalf("unknown module class = %s, want %s", f.EvidenceClass, EvidenceAnomaly)
	}
}

func TestFindingValidationRejectsUnknownEvidenceClass(t *testing.T) {
	f := NewFinding("process_scanner", RiskHigh, "title", "description")
	f.EvidenceClass = EvidenceClass("MAGIC")
	if err := f.Validate(); err == nil {
		t.Fatal("expected invalid evidence class to fail validation")
	}
}

func TestFindingValidationRejectsEmptyEvidenceClass(t *testing.T) {
	f := NewFinding("process_scanner", RiskHigh, "title", "description")
	f.EvidenceClass = ""
	if err := f.Validate(); err == nil {
		t.Fatal("expected empty evidence class to fail validation")
	}
}

func TestInfoFindingDefaultsToContext(t *testing.T) {
	info := NewFinding("process_scanner", RiskInfo, "audit", "context only")
	if info.EvidenceClass != EvidenceContext {
		t.Fatalf("INFO class = %s, want %s", info.EvidenceClass, EvidenceContext)
	}
}

func TestFindingEvidenceClassThreatAssessmentInfluence(t *testing.T) {
	tests := []struct {
		class   EvidenceClass
		affects bool
	}{
		{EvidenceConfirmedIndicator, true},
		{EvidenceMaliciousBehavior, true},
		{EvidenceForensicTrace, true},
		{EvidenceAnomaly, false},
		{EvidenceExposure, false},
		{EvidencePosture, false},
		{EvidenceContext, false},
	}
	for _, tt := range tests {
		if !tt.class.Valid() {
			t.Errorf("%s should be valid", tt.class)
		}
		if got := tt.class.AffectsThreatAssessment(); got != tt.affects {
			t.Errorf("%s.AffectsThreatAssessment() = %t, want %t", tt.class, got, tt.affects)
		}
	}
}

func TestFindingJSONIncludesEvidenceClass(t *testing.T) {
	raw, err := json.Marshal(NewFinding("process_scanner", RiskHigh, "title", "description"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		EvidenceClass EvidenceClass `json:"evidence_class"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.EvidenceClass != EvidenceMaliciousBehavior {
		t.Fatalf("serialized evidence class = %s, want %s", got.EvidenceClass, EvidenceMaliciousBehavior)
	}
}

func TestSortFindingsOrdersByEvidenceClassBeforeRisk(t *testing.T) {
	posture := NewFinding("security_config_scanner", RiskCritical, "posture", "supporting")
	threat := NewFinding("process_scanner", RiskHigh, "threat", "threat-bearing")
	findings := []Finding{posture, threat}

	SortFindings(findings)

	if findings[0].Title != "threat" {
		t.Fatalf("first finding = %q, want threat", findings[0].Title)
	}
}
