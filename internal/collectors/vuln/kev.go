// Shared CISA KEV activation logic: the "__cisa_kev__" group written by
// internal/iocupdate never matches via the normal substring pattern
// rule; scanners call into these helpers instead. KEV entries carry the
// product name in `affected` and NO version data → findings are
// presence-based leads at confidence 45.
package vuln

import (
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

// kevPattern marks the dedicated CISA KEV software group.
const kevPattern = "__cisa_kev__"

// kevFinding builds a lead finding for a KEV entry matched against a
// package/software name. Reused by the Windows and Linux scanners.
func kevFinding(module, itemName, itemVersion string, cve cveEntry) core.Finding {
	risk := core.RiskMedium
	switch strings.ToUpper(cve.Severity) {
	case "CRITICAL":
		risk = core.RiskCritical
	case "HIGH":
		risk = core.RiskHigh
	}
	f := core.NewFinding(module, risk,
		fmt.Sprintf("Known exploited vulnerability (CISA KEV): %s %s — %s",
			itemName, itemVersion, cve.ID),
		fmt.Sprintf("%s (%s). Product match: %s. %s [KEV due date applies.]",
			cve.Name, cve.Severity, cve.AffectedVer, truncate(cve.Description, 160)))
	f.Confidence = 45
	f.Details = map[string]any{
		"software":   itemName,
		"product":    cve.AffectedVer,
		"cve":        cve.ID,
		"cvss":       fmt.Sprintf("%.1f", cve.CVSS),
		"kev_source": "cisa_kev",
	}
	f.MitreID = "T1203"
	f.Remediation = fmt.Sprintf(
		"Verify patch status of %s against the vendor advisory for %s (actively exploited per CISA KEV).",
		itemName, cve.ID)
	return f
}
