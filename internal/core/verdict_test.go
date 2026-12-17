package core

import "testing"

func TestAssessNeverCallsIncompleteScanClean(t *testing.T) {
	got := Assess([]Result{{Scanner: "a", Required: true, Status: StatusFailed}}, true, false)
	if got.Verdict != VerdictLimitedVisibility || got.Complete || got.Coverage != 0 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessTreatsTimeoutAndUnavailableContentAsLimiting(t *testing.T) {
	results := []Result{{Scanner: "required", Required: true, Status: StatusSuccess}}
	for _, tc := range []struct {
		name         string
		contentReady bool
		timedOut     bool
	}{
		{name: "unavailable content", contentReady: false},
		{name: "timeout", contentReady: true, timedOut: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assessment := Assess(results, tc.contentReady, tc.timedOut)
			if assessment.Verdict != VerdictLimitedVisibility || assessment.Complete {
				t.Fatalf("assessment=%+v", assessment)
			}
		})
	}
}

func TestAssessAllowsNoIndicatorsForAssessmentSufficientPartial(t *testing.T) {
	got := Assess([]Result{{
		Scanner: "process_scanner", Required: true, Status: StatusPartial,
		AssessmentCoverageSufficient: true,
	}}, true, false)
	if got.Verdict != VerdictNoIndicators || got.Complete || got.Coverage != 50 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessTreatsUnclassifiedPartialAsLimiting(t *testing.T) {
	got := Assess([]Result{{Scanner: "a", Required: true, Status: StatusPartial}}, true, false)
	if got.Verdict != VerdictLimitedVisibility || got.Complete || got.Coverage != 50 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessEvidenceWinsOverIncompleteCoverage(t *testing.T) {
	critical := NewFinding("a", RiskCritical, "known malware", "hash match")
	critical.EvidenceClass = EvidenceConfirmedIndicator
	critical.Confidence = 98
	got := Assess([]Result{
		{Scanner: "a", Required: true, Status: StatusSuccess, Findings: []Finding{critical}},
		{Scanner: "b", Required: true, Status: StatusFailed},
	}, true, false)
	if got.Verdict != VerdictCompromised || got.Complete || got.Coverage != 50 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessExcludesUnsupportedCollectorsFromCoverage(t *testing.T) {
	got := Assess([]Result{
		{Scanner: "supported", Required: true, Status: StatusSuccess},
		{Scanner: "unsupported", Required: true, Status: StatusUnsupported},
	}, true, false)
	if got.Verdict != VerdictNoIndicators || !got.Complete || got.Coverage != 100 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessPostureDoesNotBecomeThreatVerdict(t *testing.T) {
	posture := NewFinding("security_config_scanner", RiskCritical, "Firewall disabled", "host firewall is disabled")
	posture.Confidence = 100
	got := Assess([]Result{{Scanner: "security_config_scanner", Required: true, Status: StatusSuccess, Findings: []Finding{posture}}}, true, false)
	if got.Verdict != VerdictNoIndicators {
		t.Fatalf("posture finding changed threat assessment: %+v", got)
	}
}

func TestPrivacySafeSyntheticCleanHostCorpusDoesNotEscalate(t *testing.T) {
	classes := []EvidenceClass{EvidenceAnomaly, EvidenceExposure, EvidencePosture, EvidenceContext}
	findings := make([]Finding, 0, len(classes))
	for _, class := range classes {
		finding := NewFinding("synthetic", RiskCritical, "Privacy-safe supporting observation", "No host identifiers or secret values.")
		finding.EvidenceClass = class
		finding.Confidence = 100
		findings = append(findings, finding)
	}
	assessment := Assess([]Result{
		{Scanner: "supporting", Required: true, Status: StatusSuccess, Findings: findings},
		{Scanner: "process_scanner", Required: true, Status: StatusPartial, AssessmentCoverageSufficient: true},
	}, true, false)
	if assessment.Verdict != VerdictNoIndicators || assessment.Complete {
		t.Fatalf("synthetic clean-host corpus escalated: %+v", assessment)
	}
}

func TestAssessLowConfidenceHeuristicDoesNotBecomeThreatVerdict(t *testing.T) {
	heuristic := NewFinding("file_scanner", RiskHigh, "Packed executable", "packer sections present")
	heuristic.Confidence = 55
	got := Assess([]Result{{Scanner: "file_scanner", Required: true, Status: StatusSuccess, Findings: []Finding{heuristic}}}, true, false)
	if got.Verdict != VerdictNoIndicators {
		t.Fatalf("low-confidence heuristic changed threat assessment: %+v", got)
	}
}

func TestAssessHighConfidenceBehaviorIsSuspicious(t *testing.T) {
	behavior := NewFinding("process_scanner", RiskHigh, "Encoded PowerShell", "suspicious command line")
	behavior.EvidenceClass = EvidenceMaliciousBehavior
	behavior.Confidence = 85
	got := Assess([]Result{{Scanner: "process_scanner", Required: true, Status: StatusSuccess, Findings: []Finding{behavior}}}, true, false)
	if got.Verdict != VerdictSuspiciousActivity {
		t.Fatalf("expected suspicious activity, got %+v", got)
	}
}

func TestAssessCorrelationOriginDoesNotStrengthenMaliciousBehavior(t *testing.T) {
	for _, module := range []string{"correlation_engine", "process_scanner"} {
		t.Run(module, func(t *testing.T) {
			finding := NewFinding(module, RiskCritical, "Critical malicious behavior", "observed behavior")
			finding.EvidenceClass = EvidenceMaliciousBehavior
			finding.Confidence = 80

			got := Assess([]Result{{Scanner: module, Status: StatusSuccess, Findings: []Finding{finding}}}, true, false)
			if got.Verdict != VerdictSuspiciousActivity {
				t.Fatalf("module %q received origin-based assessment advantage: got %s, want %s", module, got.Verdict, VerdictSuspiciousActivity)
			}
		})
	}
}

func TestAssessEvidenceThresholdBoundaries(t *testing.T) {
	tests := []struct {
		name       string
		module     string
		class      EvidenceClass
		risk       RiskLevel
		confidence int
		want       Verdict
	}{
		{name: "confirmed info below suspicious", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskInfo, confidence: 59, want: VerdictNoIndicators},
		{name: "confirmed info at suspicious", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskInfo, confidence: 60, want: VerdictSuspiciousActivity},
		{name: "confirmed critical below compromised", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskCritical, confidence: 89, want: VerdictLikelyCompromised},
		{name: "confirmed critical at compromised", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskCritical, confidence: 90, want: VerdictCompromised},
		{name: "confirmed high below likely", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskHigh, confidence: 79, want: VerdictSuspiciousActivity},
		{name: "confirmed high at likely", module: "scanner", class: EvidenceConfirmedIndicator, risk: RiskHigh, confidence: 80, want: VerdictLikelyCompromised},
		{name: "standalone malicious critical below likely", module: "scanner", class: EvidenceMaliciousBehavior, risk: RiskCritical, confidence: 89, want: VerdictSuspiciousActivity},
		{name: "standalone malicious critical at likely", module: "scanner", class: EvidenceMaliciousBehavior, risk: RiskCritical, confidence: 90, want: VerdictLikelyCompromised},
		{name: "malicious high below suspicious", module: "scanner", class: EvidenceMaliciousBehavior, risk: RiskHigh, confidence: 69, want: VerdictNoIndicators},
		{name: "malicious high at suspicious", module: "scanner", class: EvidenceMaliciousBehavior, risk: RiskHigh, confidence: 70, want: VerdictSuspiciousActivity},
		{name: "forensic high below suspicious", module: "scanner", class: EvidenceForensicTrace, risk: RiskHigh, confidence: 74, want: VerdictNoIndicators},
		{name: "forensic high at suspicious", module: "scanner", class: EvidenceForensicTrace, risk: RiskHigh, confidence: 75, want: VerdictSuspiciousActivity},
		{name: "malicious info remains non-assessment-bearing", module: "scanner", class: EvidenceMaliciousBehavior, risk: RiskInfo, confidence: 100, want: VerdictNoIndicators},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := NewFinding(tt.module, tt.risk, "boundary finding", "threshold test")
			finding.EvidenceClass = tt.class
			finding.Confidence = tt.confidence
			got := Assess([]Result{{Scanner: tt.module, Status: StatusSuccess, Findings: []Finding{finding}}}, true, false)
			if got.Verdict != tt.want {
				t.Fatalf("Assess() verdict = %s, want %s", got.Verdict, tt.want)
			}
		})
	}
}

func TestModuleSupportedMatchesCollectorPlatforms(t *testing.T) {
	tests := []struct {
		name   string
		module string
		goos   string
		want   bool
	}{
		{name: "amcache on windows", module: "amcache_scanner", goos: "windows", want: true},
		{name: "amcache on linux", module: "amcache_scanner", goos: "linux", want: false},
		{name: "dns on windows", module: "dns_scanner", goos: "windows", want: true},
		{name: "dns on linux", module: "dns_scanner", goos: "linux", want: false},
		{name: "prefetch on windows", module: "prefetch_scanner", goos: "windows", want: true},
		{name: "prefetch on darwin", module: "prefetch_scanner", goos: "darwin", want: false},
		{name: "scheduled tasks on windows", module: "scheduled_task_scanner", goos: "windows", want: true},
		{name: "scheduled tasks on linux", module: "scheduled_task_scanner", goos: "linux", want: false},
		{name: "certificate store on unix", module: "certificate_store_scanner", goos: "freebsd", want: true},
		{name: "certificate store on plan9", module: "certificate_store_scanner", goos: "plan9", want: false},
		{name: "credentials on darwin", module: "credential_scanner", goos: "darwin", want: true},
		{name: "credentials on freebsd", module: "credential_scanner", goos: "freebsd", want: false},
		{name: "event log on linux", module: "eventlog_scanner", goos: "linux", want: true},
		{name: "event log on freebsd", module: "eventlog_scanner", goos: "freebsd", want: false},
		{name: "persistence on darwin", module: "persistence_scanner", goos: "darwin", want: true},
		{name: "persistence on plan9", module: "persistence_scanner", goos: "plan9", want: false},
		{name: "security config on linux", module: "security_config_scanner", goos: "linux", want: true},
		{name: "security config on freebsd", module: "security_config_scanner", goos: "freebsd", want: false},
		{name: "services on windows", module: "service_scanner", goos: "windows", want: true},
		{name: "services on plan9", module: "service_scanner", goos: "plan9", want: false},
		{name: "usb on darwin", module: "usb_scanner", goos: "darwin", want: true},
		{name: "usb on freebsd", module: "usb_scanner", goos: "freebsd", want: false},
		{name: "memory on linux", module: "memory_scanner", goos: "linux", want: true},
		{name: "memory on darwin", module: "memory_scanner", goos: "darwin", want: false},
		{name: "vulnerability on windows", module: "vulnerability_scanner", goos: "windows", want: true},
		{name: "vulnerability on darwin", module: "vulnerability_scanner", goos: "darwin", want: false},
		{name: "portable scanner", module: "hosts_scanner", goos: "plan9", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ModuleSupported(tt.module, tt.goos); got != tt.want {
				t.Fatalf("ModuleSupported(%q, %q)=%t, want %t", tt.module, tt.goos, got, tt.want)
			}
		})
	}
}

func TestProfilesExcludeVulnerabilityScanner(t *testing.T) {
	for _, profile := range []Profile{ProfileFull, ProfileStandard, ProfileDeep} {
		if profile.ModuleSet()["vulnerability_scanner"] {
			t.Fatalf("%s unexpectedly enables vulnerability scanner", profile)
		}
	}
}
