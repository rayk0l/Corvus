package core

import (
	"strings"
	"testing"
	"time"
)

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

func TestProcessNetworkCorrelationIdentityGates(t *testing.T) {
	start := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	otherStart := start.Add(time.Second)
	observed := start.Add(time.Minute)
	pid := int32(42)
	otherPID := int32(43)

	processFinding := Finding{Module: "process_scanner", ProcessID: &pid, ProcessStartTime: &start, ObservedAt: &observed, RawObservationID: "process:000001"}
	linkedNetwork := Finding{Module: "network_scanner", ProcessID: &pid, ProcessStartTime: &start, ObservedAt: &observed, RawObservationID: "network:000001"}
	if got := correlationProcessLinkage(processFinding, linkedNetwork); got != ProcessLinked {
		t.Fatalf("compatible process/network identity = %s, want LINKED", got)
	}
	if correlationInputsMayBeDependent([]Finding{processFinding, linkedNetwork}) {
		t.Fatal("linked process/network views were treated as proven dependent")
	}
	linkedNetwork.RawObservationID = processFinding.RawObservationID
	if !correlationInputsMayBeDependent([]Finding{processFinding, linkedNetwork}) {
		t.Fatal("shared raw observation was not treated as dependent")
	}
	linkedNetwork.RawObservationID = "network:000001"

	pidReuse := linkedNetwork
	pidReuse.ProcessStartTime = &otherStart
	if got := correlationProcessLinkage(processFinding, pidReuse); got != ProcessNotLinked {
		t.Fatalf("PID reuse identity = %s, want NOT_LINKED", got)
	}

	pidOnly := linkedNetwork
	pidOnly.ProcessStartTime = nil
	if got := correlationProcessLinkage(processFinding, pidOnly); got != ProcessLinkageIndeterminate {
		t.Fatalf("PID-only identity = %s, want INDETERMINATE", got)
	}

	differentPID := linkedNetwork
	differentPID.ProcessID = &otherPID
	if got := correlationProcessLinkage(processFinding, differentPID); got != ProcessNotLinked {
		t.Fatalf("different PID identity = %s, want NOT_LINKED", got)
	}

	basenameOnly := Finding{Module: "network_scanner", ProcessName: "powershell.exe", ExecutablePath: processFinding.ExecutablePath}
	if got := correlationProcessLinkage(Finding{Module: "process_scanner", ProcessName: "powershell.exe"}, basenameOnly); got != ProcessLinkageIndeterminate {
		t.Fatalf("basename-only identity = %s, want INDETERMINATE", got)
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

func TestCorrelateSystemLogClearAndDisabledControlAsFactualHostObservations(t *testing.T) {
	findings := []Finding{
		correlationTestFinding("eventlog_scanner", "eventlog.log_cleared", RiskHigh, EvidenceMaliciousBehavior, 83,
			"System log-clear event"),
		correlationTestFinding("security_config_scanner", "security.control_disabled", RiskHigh, EvidencePosture, 75,
			"Disabled security control"),
	}

	got := Correlate(findings)
	if len(got) != 1 {
		t.Fatalf("expected one factual host-level correlation, got %+v", got)
	}
	correlation := got[0]
	if correlation.Kind != "correlation.log_clear_disabled_control" {
		t.Errorf("Kind = %q, want stable rule identity", correlation.Kind)
	}
	if !strings.HasPrefix(correlation.Title, "Correlated observations:") {
		t.Errorf("title does not identify factual correlated observations: %q", correlation.Title)
	}
	if correlation.EvidenceClass != EvidenceAnomaly || correlation.Risk != RiskHigh {
		t.Errorf("correlation semantics = %s/%s, want %s/%s", correlation.EvidenceClass, correlation.Risk, EvidenceAnomaly, RiskHigh)
	}
	if correlation.Confidence != 75 {
		t.Errorf("correlation confidence = %d, want weakest input confidence 75", correlation.Confidence)
	}

	description := strings.ToLower(correlation.Description)
	for _, fact := range []string{"system log-clear event", "disabled security control", "same host"} {
		if !strings.Contains(description, fact) {
			t.Errorf("description %q omits factual phrase %q", correlation.Description, fact)
		}
	}
	for _, unsupported := range []string{"attacker", "tamper", "payload", "before", "because", "caused", "therefore"} {
		if strings.Contains(description, unsupported) {
			t.Errorf("description %q makes unsupported actor, tampering, payload, or causal claim via %q", correlation.Description, unsupported)
		}
	}
}

func TestCorrelateSystemLogClearAndDisabledControlRequireExactClassesAndConfidence(t *testing.T) {
	tests := []struct {
		name         string
		logClass     EvidenceClass
		logConf      int
		controlClass EvidenceClass
		controlConf  int
	}{
		{name: "log clear below confidence threshold", logClass: EvidenceMaliciousBehavior, logConf: 74, controlClass: EvidencePosture, controlConf: 75},
		{name: "disabled control below confidence threshold", logClass: EvidenceMaliciousBehavior, logConf: 75, controlClass: EvidencePosture, controlConf: 74},
		{name: "log clear has wrong evidence class", logClass: EvidenceForensicTrace, logConf: 75, controlClass: EvidencePosture, controlConf: 75},
		{name: "disabled control has wrong evidence class", logClass: EvidenceMaliciousBehavior, logConf: 75, controlClass: EvidenceAnomaly, controlConf: 75},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := []Finding{
				correlationTestFinding("eventlog_scanner", "eventlog.log_cleared", RiskHigh, tt.logClass, tt.logConf, "System log-clear event"),
				correlationTestFinding("security_config_scanner", "security.control_disabled", RiskHigh, tt.controlClass, tt.controlConf, "Disabled security control"),
			}
			if got := Correlate(findings); len(got) != 0 {
				t.Fatalf("ineligible evidence created correlation: %+v", got)
			}
		})
	}
}

func TestCorrelateSystemLogClearAndConfirmedFileIndicatorAsFactualHostObservations(t *testing.T) {
	findings := []Finding{
		correlationTestFinding("eventlog_scanner", "eventlog.log_cleared", RiskHigh, EvidenceMaliciousBehavior, 78,
			"System log-clear event"),
		correlationTestFinding("file_scanner", "file_scanner.finding", RiskCritical, EvidenceConfirmedIndicator, 80,
			"Confirmed file indicator"),
	}

	got := Correlate(findings)
	if len(got) != 1 {
		t.Fatalf("expected one factual host-level correlation, got %+v", got)
	}
	correlation := got[0]
	if correlation.Kind != "correlation.log_clear_confirmed_file_indicator" {
		t.Errorf("Kind = %q, want stable rule identity", correlation.Kind)
	}
	wantTitle := "Correlated observations: System Log Clear + Confirmed File Indicator"
	if correlation.Title != wantTitle {
		t.Errorf("title = %q, want %q", correlation.Title, wantTitle)
	}
	if correlation.EvidenceClass != EvidenceAnomaly || correlation.Risk != RiskCritical {
		t.Errorf("correlation semantics = %s/%s, want %s/%s", correlation.EvidenceClass, correlation.Risk, EvidenceAnomaly, RiskCritical)
	}
	if correlation.Confidence != 78 {
		t.Errorf("correlation confidence = %d, want weakest input confidence 78", correlation.Confidence)
	}

	description := strings.ToLower(correlation.Description)
	for _, fact := range []string{"system log-clear event", "confirmed file indicator", "same host"} {
		if !strings.Contains(description, fact) {
			t.Errorf("description %q omits factual phrase %q", correlation.Description, fact)
		}
	}
	for _, unsupported := range []string{"while", "malicious activity", "execution", "attacker", "compromise"} {
		if strings.Contains(description, unsupported) {
			t.Errorf("description %q makes an unsupported activity or actor claim via %q", correlation.Description, unsupported)
		}
	}
}

func TestCorrelateSystemLogClearAndFileRequireConfirmedIndicatorAndConfidence(t *testing.T) {
	tests := []struct {
		name      string
		logClass  EvidenceClass
		logConf   int
		fileKind  string
		fileClass EvidenceClass
		fileConf  int
	}{
		{name: "packed file heuristic", logClass: EvidenceMaliciousBehavior, logConf: 75, fileKind: "file.packed", fileClass: EvidenceMaliciousBehavior, fileConf: 55},
		{name: "log clear below confidence threshold", logClass: EvidenceMaliciousBehavior, logConf: 74, fileKind: "file_scanner.finding", fileClass: EvidenceConfirmedIndicator, fileConf: 80},
		{name: "file indicator below confidence threshold", logClass: EvidenceMaliciousBehavior, logConf: 75, fileKind: "file_scanner.finding", fileClass: EvidenceConfirmedIndicator, fileConf: 79},
		{name: "log clear has wrong evidence class", logClass: EvidenceForensicTrace, logConf: 75, fileKind: "file_scanner.finding", fileClass: EvidenceConfirmedIndicator, fileConf: 80},
		{name: "file finding has wrong evidence class", logClass: EvidenceMaliciousBehavior, logConf: 75, fileKind: "file_scanner.finding", fileClass: EvidenceMaliciousBehavior, fileConf: 90},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := []Finding{
				correlationTestFinding("eventlog_scanner", "eventlog.log_cleared", RiskHigh, tt.logClass, tt.logConf, "System log-clear event"),
				correlationTestFinding("file_scanner", tt.fileKind, RiskCritical, tt.fileClass, tt.fileConf, "File observation"),
			}
			if got := Correlate(findings); len(got) != 0 {
				t.Fatalf("ineligible evidence created correlation: %+v", got)
			}
		})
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
