package core

import "testing"

func correlationTestFinding(module, kind string, risk RiskLevel, class EvidenceClass, confidence int, title string) Finding {
	f := NewFinding(module, risk, title, "test observation")
	f.Kind = kind
	f.EvidenceClass = class
	f.Confidence = confidence
	return f
}

func assessCorrelationTestFindings(findings []Finding) Assessment {
	return Assess([]Result{{
		Scanner:  "test",
		Required: true,
		Status:   StatusSuccess,
		Findings: findings,
	}}, true, false)
}

func TestCorrelateThreatIntelPeerAndUnrelatedPersistenceDoNotCreateActiveC2(t *testing.T) {
	findings := []Finding{
		correlationTestFinding("network_scanner", "network.threat_intel_peer", RiskCritical, EvidenceAnomaly, 95,
			"Established TCP peer IP matched local threat-intelligence set"),
		correlationTestFinding("persistence_scanner", "persistence.suspicious", RiskMedium, EvidenceAnomaly, 60,
			"Unrelated Run key observation"),
	}

	correlations := Correlate(findings)
	if len(correlations) != 0 {
		t.Fatalf("unlinked supporting observations created a correlation: %+v", correlations)
	}

	allFindings := append(append([]Finding{}, findings...), correlations...)
	if got := assessCorrelationTestFindings(allFindings); got.Verdict != VerdictNoIndicators {
		t.Fatalf("unrelated supporting observations manufactured verdict %s", got.Verdict)
	}
}

func TestCorrelateStaleMaliciousIPKindDoesNotCreateActiveC2(t *testing.T) {
	findings := []Finding{
		correlationTestFinding("network_scanner", "network.malicious_ip", RiskCritical, EvidenceMaliciousBehavior, 95,
			"Legacy malicious IP finding"),
		correlationTestFinding("persistence_scanner", "persistence.suspicious", RiskMedium, EvidenceMaliciousBehavior, 60,
			"Unrelated persistence finding"),
	}

	if got := Correlate(findings); len(got) != 0 {
		t.Fatalf("stale network.malicious_ip kind created a suspended correlation: %+v", got)
	}
}

func TestCorrelateSuspiciousCommandLineAndScheduledTaskFailClosedWithoutLinkage(t *testing.T) {
	findings := []Finding{
		correlationTestFinding("process_scanner", "process.suspicious_cmdline", RiskHigh, EvidenceMaliciousBehavior, 60,
			"Suspicious command line for process A"),
		correlationTestFinding("scheduled_task_scanner", "scheduled_task.hidden", RiskMedium, EvidenceAnomaly, 60,
			"Unrelated scheduled task B"),
	}

	if got := Correlate(findings); len(got) != 0 {
		t.Fatalf("findings without a shared process identity or other linkage correlated: %+v", got)
	}
}

func TestCorrelateBroadProcessSyntaxAndScheduledTaskRemainUnrelated(t *testing.T) {
	processKinds := []string{
		"process.powershell_no_profile",
		"process.powershell_network_method",
		"process.powershell_frombase64string",
		"process.bitsadmin_transfer",
		"process.cmd_echo_pipe",
		"process.general_userland_url",
		"process.general_userland_base64like",
		"process.general_userland_hidden",
	}

	for _, kind := range processKinds {
		t.Run(kind, func(t *testing.T) {
			findings := []Finding{
				correlationTestFinding("process_scanner", kind, RiskInfo, EvidenceContext, 80,
					"Supporting command-line syntax observation"),
				correlationTestFinding("scheduled_task_scanner", "scheduled_task.hidden", RiskMedium, EvidenceAnomaly, 60,
					"Unrelated scheduled task"),
			}

			correlations := Correlate(findings)
			if len(correlations) != 0 {
				t.Fatalf("unlinked Process and Scheduled Task observations correlated: %+v", correlations)
			}
			if got := assessCorrelationTestFindings(findings); got.Verdict != VerdictNoIndicators {
				t.Fatalf("unrelated supporting observations manufactured verdict %s", got.Verdict)
			}
		})
	}
}

func TestCorrelateServiceInstallAndSupportingNetworkAnomalyDoNotCreateThreatEvidence(t *testing.T) {
	networkFindings := []struct {
		name       string
		kind       string
		risk       RiskLevel
		confidence int
	}{
		{name: "threat intelligence peer", kind: "network.threat_intel_peer", risk: RiskCritical, confidence: 95},
		{name: "dual-use process peer", kind: "network.dual_use_process_peer", risk: RiskHigh, confidence: 85},
		{name: "script engine peer", kind: "network.script_engine_peer", risk: RiskMedium, confidence: 70},
		{name: "user-path connection", kind: "network.user_path_connection", risk: RiskMedium, confidence: 55},
	}

	for _, tt := range networkFindings {
		t.Run(tt.name, func(t *testing.T) {
			findings := []Finding{
				correlationTestFinding("eventlog_scanner", "eventlog.service_installed", RiskMedium, EvidenceForensicTrace, 75,
					"System service-install event"),
				correlationTestFinding("network_scanner", tt.kind, tt.risk, EvidenceAnomaly, tt.confidence,
					"Supporting network observation"),
			}

			correlations := Correlate(findings)
			if len(correlations) != 0 {
				t.Errorf("unlinked service and network observations correlated: %+v", correlations)
			}

			allFindings := append(append([]Finding{}, findings...), correlations...)
			if got := assessCorrelationTestFindings(allFindings); got.Verdict != VerdictNoIndicators {
				t.Errorf("supporting network anomaly gained threat-bearing effect: verdict=%s", got.Verdict)
			}
		})
	}
}

// logClearAsProduced mirrors eventlog.systemLogClearFinding: the producer
// classifies a System 104 log clear as ANOMALY. The removed rules required
// MALICIOUS_BEHAVIOR, which is why they never fired outside tests.
func logClearAsProduced() Finding {
	f := correlationTestFinding("eventlog_scanner", "eventlog.log_cleared", RiskMedium, EvidenceAnomaly, 75,
		"System event log was cleared")
	f.RawObservationID = "System:104:1"
	return f
}

// Negative: a log clear next to a disabled control (common after maintenance
// on hosts where LSASS PPL or a firewall profile is off) is two independent,
// unlinked supporting observations. No correlation and no verdict.
func TestLogClearAndDisabledControlDoNotCorrelate(t *testing.T) {
	findings := []Finding{
		logClearAsProduced(),
		correlationTestFinding("security_config_scanner", "security.control_disabled", RiskHigh, EvidencePosture, 75,
			"LSASS not protected (PPL off)"),
	}
	if got := Correlate(findings); len(got) != 0 {
		t.Fatalf("unlinked log clear and posture setting correlated: %+v", got)
	}
	if got := assessCorrelationTestFindings(findings); got.Verdict != VerdictNoIndicators {
		t.Fatalf("supporting observations manufactured verdict %s", got.Verdict)
	}
}

// Same inputs labelled with the stronger classes the removed rule expected:
// still no correlation, so re-labelling an input cannot revive a host-level
// co-occurrence rule by accident.
func TestRelabelledLogClearDoesNotReviveRemovedRule(t *testing.T) {
	clear := logClearAsProduced()
	clear.EvidenceClass = EvidenceMaliciousBehavior
	clear.Confidence = 83
	findings := []Finding{
		clear,
		correlationTestFinding("security_config_scanner", "security.control_disabled", RiskHigh, EvidencePosture, 75,
			"Disabled security control"),
	}
	if got := Correlate(findings); len(got) != 0 {
		t.Fatalf("removed log-clear rule fired: %+v", got)
	}
}

// Positive: removing the log-clear + confirmed-file rule loses no assessment.
// The confirmed indicator alone drives the verdict, and no correlation
// finding restates it.
func TestConfirmedFileIndicatorDrivesVerdictWithoutCorrelation(t *testing.T) {
	indicator := correlationTestFinding("file_scanner", "file_scanner.finding", RiskCritical, EvidenceConfirmedIndicator, 98,
		"File SHA-256 matched local hash indicator")
	indicator.Details = map[string]any{LocatorPath: `C:\Users\Public\x.exe`, LocatorSHA256: "ab"}

	alone := assessCorrelationTestFindings([]Finding{indicator})
	withClear := []Finding{logClearAsProduced(), indicator}
	if got := Correlate(withClear); len(got) != 0 {
		t.Fatalf("log clear + confirmed file produced a restating correlation: %+v", got)
	}
	combined := assessCorrelationTestFindings(withClear)
	if alone.Verdict != VerdictCompromised || combined.Verdict != alone.Verdict {
		t.Fatalf("verdict alone=%s with log clear=%s, want both %s", alone.Verdict, combined.Verdict, VerdictCompromised)
	}
}

// Tripwire: there are no active rules. Adding one must come with a positive
// test built from the producers' real output (class, kind, confidence) and a
// benign/negative test, so a rule cannot again be "covered" only by fixtures
// that no producer emits. Update this test together with the new rule.
func TestCorrelationRulesMatchProducerSemantics(t *testing.T) {
	if len(correlationRules) != 0 {
		t.Fatalf("%d correlation rule(s) present: add producer-backed positive and benign tests for each, then update this tripwire", len(correlationRules))
	}
}

func TestCorrelateEmpty(t *testing.T) {
	if got := Correlate(nil); len(got) != 0 {
		t.Errorf("empty input should yield no correlations")
	}
}

func TestCorrelateDoesNotTreatCredentialExposureAsCredentialTheft(t *testing.T) {
	cred := NewFinding("credential_scanner", RiskHigh, "SSH private key present", "existence only")
	cred.Confidence = 70
	net := NewFinding("network_scanner", RiskHigh, "Suspicious outbound connection", "behavioral network signal")
	net.Confidence = 85

	for _, got := range Correlate([]Finding{cred, net}) {
		if got.Risk == RiskCritical || got.Title == "Attack Chain: Credential Theft + Suspicious Network" {
			t.Fatalf("credential exposure was promoted into unsupported theft chain: %+v", got)
		}
	}
}

func TestCorrelateDoesNotPromoteGenericPackerPlusNetwork(t *testing.T) {
	packed := NewFinding("file_scanner", RiskHigh, "Packed executable", "packer section")
	packed.Kind = "file.packed"
	packed.Confidence = 55
	net := NewFinding("network_scanner", RiskMedium, "User-path process with network", "unsigned user-path process")
	net.Kind = "network.user_path_connection"
	net.Confidence = 55

	for _, got := range Correlate([]Finding{packed, net}) {
		if got.Title == "Attack Chain: Packed Binary + Network Activity" {
			t.Fatalf("weak heuristic pair was promoted into attack chain: %+v", got)
		}
	}
}
