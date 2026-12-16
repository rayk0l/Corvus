//go:build windows

package secconfig

import (
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPostureDescriptionsAvoidAbsoluteImpactClaims(t *testing.T) {
	for _, description := range []string{bitLockerDisabledDescription, noShadowCopiesDescription} {
		lower := strings.ToLower(description)
		if strings.Contains(lower, "trivial") || strings.Contains(lower, "minimal") {
			t.Errorf("absolute impact wording: %s", description)
		}
	}
}

func TestPostureRemediationRequiresVerificationBeforeMutation(t *testing.T) {
	f := mk(core.RiskHigh, "Firewall disabled", "Observed state", "", 80)
	lower := strings.ToLower(f.Remediation)
	if strings.Contains(lower, "apply") || strings.Contains(lower, "enable") || strings.Contains(lower, "disable") {
		t.Fatalf("posture-only remediation recommends mutation: %s", f.Remediation)
	}
}
