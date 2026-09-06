package browser

import (
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestKnownMaliciousExtensionIsConfirmedIndicator(t *testing.T) {
	findings := analyseExtension("Chrome", "nkcpopggjcjnbicmceeepmaaofdcfffd", "/tmp/ext", manifest{Name: "Bad Extension", Version: "1"})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].EvidenceClass != core.EvidenceConfirmedIndicator {
		t.Fatalf("evidence class=%s want %s", findings[0].EvidenceClass, core.EvidenceConfirmedIndicator)
	}
}

func TestRiskyPermissionsRemainAnomaly(t *testing.T) {
	findings := analyseExtension("Chrome", "benign-id", "/tmp/ext", manifest{
		Name:        "Admin Helper",
		Version:     "1",
		Permissions: []string{"cookies", "tabs", "management"},
		UpdateURL:   "https://clients2.google.com/service/update2/crx",
	})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("evidence class=%s want %s", findings[0].EvidenceClass, core.EvidenceAnomaly)
	}
}
