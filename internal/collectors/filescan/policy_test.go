package filescan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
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
