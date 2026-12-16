package usb

import (
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestBadUSBIdentifierMatchDoesNotClaimCompromiseOrActivity(t *testing.T) {
	f := badUSBFinding(deviceInfo{ID: "fixture", Vid: "16d0", Pid: "0753", Friendly: "Fixture"}, "Hak5 USB Rubber Ducky")
	if f.EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("class=%s want ANOMALY", f.EvidenceClass)
	}
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	for _, forbidden := range []string{"endpoint as compromised", "executed", "exfiltrated", "disconnect"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("identifier-only finding contains %q: %s", forbidden, text)
		}
	}
}
