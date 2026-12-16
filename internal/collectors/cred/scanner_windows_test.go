//go:build windows

package cred

import (
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestExistenceOnlyCredentialFindingIsExposure(t *testing.T) {
	f := core.NewFinding(moduleName, core.RiskMedium, "Saved sessions present", "Registry entries exist.")
	markExistenceOnly(&f)
	if f.EvidenceClass != core.EvidenceExposure {
		t.Fatalf("evidence class=%s want EXPOSURE", f.EvidenceClass)
	}
	if f.Details["observation_scope"] != "existence only; contents and values not read" {
		t.Fatalf("observation scope missing: %+v", f.Details)
	}
}

func TestExistenceOnlyCredentialRemediationIsNonDestructive(t *testing.T) {
	remediation := strings.ToLower(existenceOnlyCredentialRemediation)
	for _, forbidden := range []string{"rotate", "delete", "remove", "change permissions"} {
		if strings.Contains(remediation, forbidden) {
			t.Fatalf("existence-only remediation contains %q: %s", forbidden, remediation)
		}
	}
}
