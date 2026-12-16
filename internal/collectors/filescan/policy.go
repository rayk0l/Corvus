package filescan

// Signed-security-tool downgrade policy (Phase 8).
//
// Generic string signatures and community YARA rules legitimately trip
// on well-known security/audit tooling (legacy Sprint 5.x pattern:
// e.g. PingCastle's bundled Python strings matching an Impacket
// signature). Instead of suppressing those findings entirely they are
// softened to MEDIUM @ confidence 35 and annotated — visibility kept,
// noise reduced. Exact hash IOCs are NEVER downgraded: the hash layer
// returns before any policy runs.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

// securityToolVendors holds lowercase signer CNs of known security /
// audit tool vendors observed triggering generic detections in the
// field. Evidence-based: add an entry only after verifying the binary.
var securityToolVendors = map[string]bool{
	"ping castle":         true, // PingCastle.exe (Netwrix-signed, v3.3 verified)
	"netwrix corporation": true, // Netwrix signs PingCastle + own audit tooling
}

// signedSecurityTool returns the signer CN when the file carries a
// trusted embedded signature from a known security-tool vendor, else "".
func signedSecurityTool(path string) string {
	res := wintrust.CheckFileSignature(path)
	if !res.Trusted {
		return ""
	}
	cn := wintrust.SignerCommonName(path)
	if cn == "" {
		return ""
	}
	if securityToolVendors[strings.ToLower(strings.TrimSpace(cn))] {
		return cn
	}
	return ""
}

// softenFindingForVendor rewrites a generic-detection finding as a
// low-confidence note about a known security tool.
func softenFindingForVendor(f *core.Finding, cn string) {
	f.Risk = core.RiskMedium
	f.EvidenceClass = core.EvidenceContext
	f.Confidence = 35
	f.Title = "Trusted security-tool generic pattern match"
	f.Description = "A trusted, recognized security-tool binary matched generic detection vocabulary. This is retained as context and does not establish malicious use."
	if f.Details == nil {
		f.Details = make(map[string]any)
	}
	f.Details["signer_cn"] = cn
	f.Details["policy"] = "signed-security-tool"
	f.Remediation = "Known security-tool vendor matched a generic detection; confirm this tool is expected on this endpoint."
}

// applySignedVendorDowngrade inspects one finding's source file and
// softens it when the signed-vendor policy applies. A revoked-certificate
// signature is never softened: revoked certs are exactly the stolen-cert
// abuse scenario this policy must not paper over.
func applySignedVendorDowngrade(f *core.Finding, path string) {
	if wintrust.CheckFileSignature(path).Revoked {
		return
	}
	if cn := signedSecurityTool(path); cn != "" {
		softenFindingForVendor(f, cn)
	}
}

// Generic YARA vocabulary in a trusted signed file is useful context, but
// without a high-specificity rule it does not justify a high-risk alarm.
// Exact hash indicators and high-specificity YARA findings never enter here.
func softenTrustedGenericYARA(f *core.Finding, signature wintrust.Result) {
	if f == nil || f.EvidenceClass != core.EvidenceAnomaly || !signature.Signed || !signature.Trusted || signature.Revoked ||
		f.Details["detection"] != "YARA" {
		return
	}
	rule, _ := f.Details["yara_rule"].(string)
	path, _ := f.Details["path"].(string)
	f.Risk = core.RiskInfo
	f.EvidenceClass = core.EvidenceContext
	f.Confidence = 25
	f.Title = fmt.Sprintf("Trusted signed file matched generic YARA rule: %s — %s", rule, filepath.Base(path))
	f.Description = fmt.Sprintf("The file's trusted signature was verified and its bytes matched generic YARA rule '%s'. This does not establish malicious activity.", rule)
	f.Details["policy"] = "trusted-signed-generic-yara"
	f.Details["signature_trusted"] = true
	f.Remediation = "Verify the file publisher, rule match, and independent activity before drawing a security conclusion."
}
