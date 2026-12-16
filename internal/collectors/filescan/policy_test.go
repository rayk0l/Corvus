package filescan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

func TestSoftenFindingForVendor(t *testing.T) {
	f := core.NewFinding("file_scanner", core.RiskCritical,
		"Malware signature: Impacket Toolkit — PingCastle.exe", "desc")
	f.Confidence = 90
	f.Details = map[string]any{"path": "x"}

	softenFindingForVendor(&f, "Ping Castle")

	if f.Risk != core.RiskMedium {
		t.Errorf("risk should drop to MEDIUM, got %v", f.Risk)
	}
	if f.Confidence != 35 {
		t.Errorf("confidence should drop to 35, got %d", f.Confidence)
	}
	if f.EvidenceClass != core.EvidenceContext {
		t.Errorf("evidence class should become CONTEXT, got %s", f.EvidenceClass)
	}
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	if strings.Contains(text, "malware signature") || strings.Contains(text, "delete") || strings.Contains(text, "quarantine") {
		t.Errorf("softened finding retained unsupported wording: %s", text)
	}
	if f.Details["signer_cn"] != "Ping Castle" || f.Details["policy"] != "signed-security-tool" {
		t.Errorf("annotation missing: %+v", f.Details)
	}

	var nilDetails *core.Finding = &core.Finding{Details: nil}
	softenFindingForVendor(nilDetails, "x") // must not panic
}

func TestSignedSecurityToolUnknownOrUnsigned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "unsigned.exe")
	if err := os.WriteFile(p, []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := signedSecurityTool(p); got != "" {
		t.Errorf("unsigned file must not match vendor, got %q", got)
	}
}

func TestTrustedGenericYARARemainsVisibleAsContext(t *testing.T) {
	f := core.NewFinding("file_scanner", core.RiskHigh, "YARA rule match: Ransomware_Behavior — mpengine.dll", "generic match")
	f.EvidenceClass = core.EvidenceAnomaly
	f.Confidence = 60
	f.Details = map[string]any{"detection": "YARA", "yara_rule": "Ransomware_Behavior", "path": `C:\Windows\mpengine.dll`}
	softenTrustedGenericYARA(&f, wintrust.Result{Signed: true, Trusted: true})
	if f.EvidenceClass != core.EvidenceContext || f.Risk != core.RiskInfo || f.Confidence != 25 {
		t.Fatalf("trusted generic YARA=%s/%s/%d", f.EvidenceClass, f.Risk, f.Confidence)
	}
	if f.Details["policy"] != "trusted-signed-generic-yara" || !strings.Contains(f.Title, "Ransomware_Behavior") {
		t.Fatalf("generic match provenance lost: %+v", f)
	}
	if strings.Contains(strings.ToLower(f.Remediation), "delete") || strings.Contains(strings.ToLower(f.Remediation), "quarantine") {
		t.Fatalf("context remediation is destructive: %q", f.Remediation)
	}
}

func TestGenericYARANotSoftenedWithoutTrustedSignature(t *testing.T) {
	for name, signature := range map[string]wintrust.Result{
		"unsigned":           {},
		"inconsistent trust": {Trusted: true},
		"revoked":            {Signed: true, Trusted: true, Revoked: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := core.NewFinding("file_scanner", core.RiskHigh, "Generic YARA match", "generic match")
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 60
			f.Details = map[string]any{"detection": "YARA", "yara_rule": "Ransomware_Behavior", "path": `C:\Temp\sample.exe`}
			softenTrustedGenericYARA(&f, signature)
			if f.EvidenceClass != core.EvidenceAnomaly || f.Risk != core.RiskHigh || f.Confidence != 60 {
				t.Fatalf("untrusted match was softened: %+v", f)
			}
		})
	}
	f := core.NewFinding("file_scanner", core.RiskHigh, "high-specificity YARA", "")
	f.EvidenceClass = core.EvidenceConfirmedIndicator
	f.Details = map[string]any{"detection": "YARA", "yara_rule": "fixture", "path": `C:\Temp\sample.exe`}
	softenTrustedGenericYARA(&f, wintrust.Result{Signed: true, Trusted: true})
	if f.EvidenceClass != core.EvidenceConfirmedIndicator {
		t.Fatalf("confirmed indicator was softened: %+v", f)
	}
}
