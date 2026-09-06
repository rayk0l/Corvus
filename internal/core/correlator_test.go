package core

import "testing"

func f2(module string, risk RiskLevel, title string) Finding {
	f := NewFinding(module, risk, title, "d")
	f.Confidence = 60
	switch module {
	case "network_scanner":
		f.Kind = "network.malicious_ip"
	case "persistence_scanner":
		f.Kind = "persistence.suspicious"
	case "eventlog_scanner":
		f.Kind = "eventlog.log_cleared"
	case "security_config_scanner":
		f.Kind = "security.control_disabled"
	}
	return f
}

func TestCorrelateActiveC2(t *testing.T) {
	findings := []Finding{
		f2("network_scanner", RiskCritical,
			"Connection to known malicious IP: 1.2.3.4"),
		f2("persistence_scanner", RiskMedium,
			"Suspicious persistence: Runs from Temp — evil.exe"),
	}
	got := Correlate(findings)
	if len(got) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(got))
	}
	if got[0].Risk != RiskCritical || got[0].Title != "Attack Chain: Active C2 Implant" {
		t.Errorf("wrong chain: %+v", got[0])
	}
}

func TestCorrelateRequiresAllConditions(t *testing.T) {
	// persistence alone must NOT fire the C2 rule
	got := Correlate([]Finding{
		f2("persistence_scanner", RiskMedium, "Suspicious persistence: x"),
	})
	for _, g := range got {
		if g.Title == "Attack Chain: Active C2 Implant" {
			t.Error("chain fired with missing condition")
		}
	}
}

func TestCorrelateDefenseEvasion(t *testing.T) {
	got := Correlate([]Finding{
		f2("eventlog_scanner", RiskCritical, "System event log was cleared"),
		f2("security_config_scanner", RiskHigh, "IOAV Protection disabled"),
	})
	found := false
	for _, g := range got {
		if g.Title == "Attack Chain: Defense Evasion Chain" {
			found = true
			if g.Risk != RiskHigh {
				t.Errorf("want HIGH, got %v", g.Risk)
			}
		}
	}
	if !found {
		t.Fatal("defense evasion chain did not fire")
	}
}

func TestCorrelateEmpty(t *testing.T) {
	if got := Correlate(nil); len(got) != 0 {
		t.Errorf("empty input should yield no chains")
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
