package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

// The embedded extension ID list has no recorded source, so a match must
// stay visible for review without driving the verdict or claiming harm.
func TestEmbeddedIndicatorExtensionIDIsUnverifiedAnomaly(t *testing.T) {
	findings := analyseExtension("Chrome", "nkcpopggjcjnbicmceeepmaaofdcfffd", "/tmp/ext", provenanceStore, manifest{Name: "Listed Extension", Version: "1"})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.EvidenceClass != core.EvidenceAnomaly || f.EvidenceClass.AffectsThreatAssessment() {
		t.Fatalf("evidence class=%s want %s", f.EvidenceClass, core.EvidenceAnomaly)
	}
	if f.Title != "Extension ID matched embedded indicator list: Listed Extension" {
		t.Fatalf("title=%q", f.Title)
	}
	if !strings.Contains(f.Description, "no recorded source") || !strings.Contains(f.Description, "does not establish") {
		t.Fatalf("description does not state the list's missing provenance: %q", f.Description)
	}
	for _, text := range []string{f.Title, f.Description, f.Remediation} {
		if strings.Contains(strings.ToLower(text), "malicious") {
			t.Fatalf("unsupported claim in report text: %q", text)
		}
	}
	if f.Details["indicator_list"] == nil || f.Details["install_provenance"] != string(provenanceStore) {
		t.Fatalf("details=%v", f.Details)
	}
	assessment := core.Assess([]core.Result{{Status: core.StatusSuccess, Findings: findings}}, true, false)
	if assessment.Verdict != core.VerdictNoIndicators {
		t.Fatalf("unsourced extension ID changed the verdict to %s", assessment.Verdict)
	}
}

func TestEmbeddedIndicatorExtensionWithLocalizedNameIsStillReported(t *testing.T) {
	for _, name := range []string{"", "__MSG_extensionName__"} {
		findings := analyseExtension("Chrome", "nkcpopggjcjnbicmceeepmaaofdcfffd", "/tmp/ext", provenanceUnknown, manifest{Name: name})
		if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceAnomaly ||
			!strings.HasSuffix(findings[0].Title, "nkcpopggjcjnbicmceeepmaaofdcfffd") {
			t.Fatalf("name=%q findings=%+v", name, findings)
		}
	}
	if findings := analyseExtension("Chrome", "unlisted-id", "/tmp/ext", provenanceUnknown, manifest{Name: "__MSG_extensionName__"}); len(findings) != 0 {
		t.Fatalf("unlisted localized extension produced findings: %+v", findings)
	}
}

func TestStoreExtensionPermissionsRemainContext(t *testing.T) {
	findings := analyseExtension("Chrome", "benign-id", "/tmp/ext", provenanceStore, manifest{
		Name:        "Admin Helper",
		Version:     "1",
		Permissions: []string{"cookies", "tabs", "management"},
		UpdateURL:   "https://clients2.google.com/service/update2/crx",
	})
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].EvidenceClass != core.EvidenceContext {
		t.Fatalf("evidence class=%s want %s", findings[0].EvidenceClass, core.EvidenceContext)
	}
	remediation := strings.ToLower(findings[0].Remediation)
	if strings.Contains(remediation, "remove") || strings.Contains(remediation, "disable") {
		t.Fatalf("context remediation changes endpoint state: %s", findings[0].Remediation)
	}
}

func TestSideloadedBroadPermissionsRemainAnomaly(t *testing.T) {
	findings := analyseExtension("Chrome", "unlisted-id", "/tmp/ext", provenanceUnpacked, manifest{
		Name:        "Unpacked Helper",
		Version:     "1",
		Permissions: []string{"cookies", "tabs"},
	})
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("sideloaded extension findings=%+v", findings)
	}
	remediation := strings.ToLower(findings[0].Remediation)
	if strings.Contains(remediation, "remove") || strings.Contains(remediation, "disable") {
		t.Fatalf("anomaly remediation changes endpoint state: %s", findings[0].Remediation)
	}
}

func TestExpectedExtensionsWithUnknownProvenanceRemainContext(t *testing.T) {
	for _, name := range []string{"Opera AI", "Rich Hints Agent", "Browser Operator"} {
		t.Run(name, func(t *testing.T) {
			findings := analyseExtension("Opera", "unlisted-id", "/tmp/ext", provenanceUnknown, manifest{
				Name: name, Version: "1", Permissions: []string{"tabs", "history", "management", "debugger"},
			})
			if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext ||
				findings[0].Risk != core.RiskMedium || findings[0].MitreID != "" {
				t.Fatalf("unknown provenance became attack evidence: %+v", findings)
			}
			if findings[0].Details["install_provenance"] != string(provenanceUnknown) ||
				!strings.Contains(strings.ToLower(findings[0].Title), "unverified") {
				t.Fatalf("missing provenance uncertainty: %+v", findings[0])
			}
		})
	}
}

func TestStoreProvenanceRequiresExactUpdateHost(t *testing.T) {
	findings := analyseExtension("Chrome", "unlisted-id", "/tmp/ext", provenanceUnknown, manifest{
		Name:        "Deceptive Update URL",
		Version:     "1",
		Permissions: []string{"cookies", "tabs"},
		UpdateURL:   "https://example.invalid/?next=clients2.google.com",
	})
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext ||
		findings[0].Details["install_provenance"] != string(provenanceUnknown) {
		t.Fatalf("deceptive update URL claimed store provenance: %+v", findings)
	}
}

func TestManifestCannotSelfAssertStoreProvenance(t *testing.T) {
	findings := analyseExtension("Chrome", "unlisted-id", "/tmp/ext", provenanceUnknown, manifest{
		Name:        "Self-asserted Store Extension",
		Version:     "1",
		Permissions: []string{"cookies", "tabs", "management"},
		UpdateURL:   "https://clients2.google.com/service/update2/crx",
	})
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext ||
		findings[0].Details["install_provenance"] != string(provenanceUnknown) {
		t.Fatalf("manifest-controlled update URL claimed store provenance: %+v", findings)
	}
}

func TestExtensionProvenanceUsesBrowserPreferences(t *testing.T) {
	profile := t.TempDir()
	preferences := `{"extensions":{"settings":{"store-id":{"from_webstore":true,"location":1},"local-id":{"from_webstore":false,"location":4},"policy-id":{"from_webstore":true,"location":7}}}}`
	if err := os.WriteFile(filepath.Join(profile, "Preferences"), []byte(preferences), 0o600); err != nil {
		t.Fatal(err)
	}
	ids := extensionProvenanceByID(profile)
	if ids["store-id"] != provenanceStore || ids["local-id"] != provenanceUnpacked || ids["policy-id"] != provenanceEnterprise {
		t.Fatalf("extension provenance=%v", ids)
	}
}

func TestSecurePreferencesProvideAuthoritativePolicyProvenance(t *testing.T) {
	profile := t.TempDir()
	preferences := `{"extensions":{"settings":{"managed-id":{"from_webstore":true,"location":1}}}}`
	securePreferences := `{"extensions":{"settings":{"managed-id":{"from_webstore":true,"location":7}}}}`
	if err := os.WriteFile(filepath.Join(profile, "Preferences"), []byte(preferences), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(profile, "Secure Preferences"), []byte(securePreferences), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := extensionProvenanceByID(profile)["managed-id"]; got != provenanceEnterprise {
		t.Fatalf("managed extension provenance=%s want %s", got, provenanceEnterprise)
	}
}

func TestPolicyInstalledExtensionRemainsContextWithoutSideloadClaim(t *testing.T) {
	findings := analyseExtension("Chrome", "policy-id", "/tmp/ext", provenanceEnterprise, manifest{
		Name:        "Enterprise Agent",
		Version:     "1",
		Permissions: []string{"cookies", "tabs", "management"},
	})
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext {
		t.Fatalf("policy extension findings=%+v", findings)
	}
	if findings[0].Title == "" || findings[0].Details["install_provenance"] != string(provenanceEnterprise) {
		t.Fatalf("policy provenance omitted: %+v", findings[0])
	}
}
