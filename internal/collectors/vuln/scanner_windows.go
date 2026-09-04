//go:build windows

// Windows vulnerability scan: registry-uninstall inventory matched
// against the bundled CVE database (see db.go for the shared core).
package vuln

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "vulnerability_scanner"

// installedSoftware enumerates registry uninstall keys.
func installedSoftware() []software {
	const (
		hlm64 = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
		hlm32 = `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
	)
	var out []software
	seen := map[string]bool{}
	scan := func(root registry.Key, path string) {
		k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			return
		}
		defer k.Close()
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			sk, err := registry.OpenKey(root, path+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			display, _, _ := sk.GetStringValue("DisplayName")
			version, _, _ := sk.GetStringValue("DisplayVersion")
			sk.Close()
			key := display + "|" + version
			if display == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, software{Name: display, Version: version})
		}
	}
	scan(registry.LOCAL_MACHINE, hlm64)
	scan(registry.LOCAL_MACHINE, hlm32)
	scan(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`)
	return out
}

// serverOnlyCVEs skipped when matched against client products.
var clientProducts = []string{"reader", "standard", "home", "professional", "player"}

func isServerCVEOnClient(cveID, swName string) bool {
	serverMarkers := []string{"iis", "exchange", "sharepoint", "sql server"}
	l := strings.ToLower(swName)
	for _, m := range serverMarkers {
		if strings.Contains(l, m) {
			return false // actually a server product
		}
	}
	for _, c := range clientProducts {
		if strings.Contains(l, c) {
			return true
		}
	}
	return false
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	if !vulnerabilityEngineEnabled {
		return nil, fmt.Errorf("%w: version-aware matcher is being rebuilt", core.ErrDisabled)
	}
	db := loadCVEs(cfg.SigpackDir)
	if len(db.Entries) == 0 {
		fmt.Println("  [!] No CVE database loaded")
		return nil, nil
	}
	swList := installedSoftware()
	fmt.Printf("  [i] %d programs x %d CVE groups\n", len(swList), len(db.Entries))

	findings := make([]core.Finding, 0)
	for _, sw := range swList {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		nameLower := strings.ToLower(sw.Name)
		for _, group := range db.Entries {
			if group.Pattern == kevPattern {
				// CISA KEV group: presence-based product match, no
				// version check (the feed carries none).
				for _, cve := range group.CVEs {
					if KevProductMatches(cve.AffectedVer, sw.Name) {
						findings = append(findings,
							kevFinding(moduleName, sw.Name, sw.Version, cve))
					}
				}
				continue // never falls through to version logic
			}
			if !strings.Contains(nameLower, strings.ToLower(group.Pattern)) {
				continue
			}
			for _, cve := range group.CVEs {
				affected := cve.AffectedVer
				if affected == "" {
					affected = cve.AffectedVer
					if affected == "" {
						// no version info in DB entry — flag as review item only if pattern is precise
						continue
					}
				}
				if !versionLT(sw.Version, affected) {
					continue // installed >= fixed threshold
				}
				if isServerCVEOnClient(cve.ID, sw.Name) {
					continue
				}
				risk := core.RiskMedium
				switch strings.ToUpper(cve.Severity) {
				case "CRITICAL":
					risk = core.RiskCritical
				case "HIGH":
					risk = core.RiskHigh
				}
				f := core.NewFinding(moduleName, risk,
					fmt.Sprintf("Vulnerable software: %s %s — %s",
						sw.Name, sw.Version, cve.ID),
					fmt.Sprintf("%s (%s). %s Fix: %s.",
						cve.Name, cve.Severity, truncate(cve.Description, 160), cve.KBFix))
				f.Confidence = 65
				f.Details = map[string]any{
					"software": sw.Name, "installed_version": sw.Version,
					"fixed_version": affected, "cve": cve.ID,
					"cvss":   fmt.Sprintf("%.1f", cve.CVSS),
					"kb_fix": cve.KBFix,
				}
				f.MitreID = "T1203"
				f.Remediation = fmt.Sprintf("Update %s to >= %s (%s).",
					sw.Name, affected, cve.KBFix)
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}
