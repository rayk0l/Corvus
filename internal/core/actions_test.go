package core

import (
	"strings"
	"testing"
)

func TestRecommendedActionsPreserveSpecificGuidanceAndWeakSafety(t *testing.T) {
	f := NewFinding("browser_scanner", RiskHigh, "Unexpected extension", "observed extension metadata")
	f.EvidenceClass = EvidenceAnomaly
	f.Remediation = "Verify the extension's installation source and policy owner."
	actions := ActionsForFinding(f)
	if len(actions) != 2 || actions[0] != f.Remediation {
		t.Fatalf("actions=%v", actions)
	}
	for _, a := range actions {
		if strings.Contains(strings.ToLower(a), "delete") || strings.Contains(strings.ToLower(a), "quarantine") {
			t.Fatalf("destructive weak action: %q", a)
		}
	}
	confirmed := f
	confirmed.EvidenceClass = EvidenceConfirmedIndicator
	confirmed.Remediation = "Preserve the matched file metadata."
	if !strings.Contains(strings.Join(ActionsForFinding(confirmed), " "), "indicator source") {
		t.Fatal("confirmed indicator lacked provenance check")
	}
}

func TestParseProfileAliasesAndRetiresQuick(t *testing.T) {
	for _, v := range []string{"full", "standard", "deep"} {
		p, err := ParseProfile(v)
		if err != nil || p != ProfileFull {
			t.Fatalf("%q -> %q, %v", v, p, err)
		}
	}
	if _, err := ParseProfile("quick"); err == nil {
		t.Fatal("quick still accepted")
	}
	if len(ProfileFull.Modules()) != len(ProfileDeep.Modules()) {
		t.Fatal("full scan omits module")
	}
}
