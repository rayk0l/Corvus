package core

import (
	"encoding/json"
	"testing"
)

func TestDefaultEvidenceClassSeparatesThreatFromSupportingObservations(t *testing.T) {
	cases := map[string]EvidenceClass{
		"process_scanner":           EvidenceAnomaly,
		"file_scanner":              EvidenceAnomaly,
		"memory_scanner":            EvidenceAnomaly,
		"service_scanner":           EvidenceAnomaly,
		"prefetch_scanner":          EvidenceAnomaly,
		"attack_vector_scanner":     EvidenceAnomaly,
		"credential_scanner":        EvidenceExposure,
		"port_scanner":              EvidenceExposure,
		"certificate_store_scanner": EvidencePosture,
		"security_config_scanner":   EvidencePosture,
		"usb_scanner":               EvidenceContext,
	}
	for module, want := range cases {
		if got := DefaultEvidenceClass(module); got != want {
			t.Errorf("DefaultEvidenceClass(%q)=%s want %s", module, got, want)
		}
	}
}

// No module default may affect the assessment: a producer that forgets to set
// a class must not be able to move the verdict, whatever its risk/confidence.
func TestNoModuleDefaultAffectsThreatAssessment(t *testing.T) {
	modules := []string{
		"process_scanner", "network_scanner", "port_scanner", "memory_scanner", "dns_scanner",
		"scheduled_task_scanner", "certificate_store_scanner", "hosts_scanner", "persistence_scanner",
		"ps_history_scanner", "eventlog_scanner", "usb_scanner", "attack_vector_scanner", "browser_scanner",
		"credential_scanner", "service_scanner", "security_config_scanner", "prefetch_scanner",
		"amcache_scanner", "file_scanner", "vulnerability_scanner", "correlation_engine", "future_scanner",
	}
	for _, module := range modules {
		f := NewFinding(module, RiskCritical, "unclassified", "producer did not set a class")
		f.Confidence = 100
		if f.EvidenceClass.AffectsThreatAssessment() {
			t.Fatalf("%s default class %s affects assessment", module, f.EvidenceClass)
		}
		got := Assess([]Result{{Scanner: module, Required: true, Status: StatusSuccess, Findings: []Finding{f}}}, true, false)
		if got.Verdict != VerdictNoIndicators {
			t.Fatalf("%s unclassified CRITICAL/100 finding produced verdict %s", module, got.Verdict)
		}
	}
}

// Explicit classification still works: the default only applies when the
// producer is silent.
func TestExplicitThreatClassStillDrivesVerdict(t *testing.T) {
	f := NewFinding("file_scanner", RiskCritical, "hash match", "exact SHA-256 list match")
	f.EvidenceClass = EvidenceConfirmedIndicator
	f.Confidence = 98
	f.Details = map[string]any{LocatorPath: `C:\x.exe`}
	got := Assess([]Result{{Scanner: "file_scanner", Required: true, Status: StatusSuccess, Findings: []Finding{f}}}, true, false)
	if got.Verdict != VerdictCompromised {
		t.Fatalf("explicit confirmed indicator verdict = %s, want %s", got.Verdict, VerdictCompromised)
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
	if got.EvidenceClass != EvidenceAnomaly {
		t.Fatalf("serialized evidence class = %s, want %s", got.EvidenceClass, EvidenceAnomaly)
	}
}

func TestSortFindingsOrdersByEvidenceClassBeforeRisk(t *testing.T) {
	posture := NewFinding("security_config_scanner", RiskCritical, "posture", "supporting")
	threat := NewFinding("process_scanner", RiskHigh, "threat", "threat-bearing")
	threat.EvidenceClass = EvidenceMaliciousBehavior
	findings := []Finding{posture, threat}

	SortFindings(findings)

	if findings[0].Title != "threat" {
		t.Fatalf("first finding = %q, want threat", findings[0].Title)
	}
}
