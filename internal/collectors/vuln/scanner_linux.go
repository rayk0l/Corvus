//go:build linux

// Linux vulnerability scan: dpkg + rpm package inventory matched
// against the bundled CVE database (see db.go for the shared core),
// plus presence-based activation of the CISA KEV group.
package vuln

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

const rpmTimeout = 10 * time.Second

const moduleName = "vulnerability_scanner"

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// linuxPackages unions the dpkg status inventory with rpm query output.
// Both sources are best-effort and read-only; errors are ignored (the
// other source or an empty inventory is still scannable).
func linuxPackages(ctx context.Context) []Pkg {
	var pkgs []Pkg
	if data, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		pkgs = append(pkgs, ParseDpkgStatus(data)...)
	}
	c, cancel := context.WithTimeout(ctx, rpmTimeout)
	defer cancel()
	out, err := exec.CommandContext(c, "rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}\\n").Output()
	if err == nil {
		// Hybrid dpkg+rpm systems can carry the same name twice;
		// keep the first occurrence (dpkg wins ties).
		seen := map[string]bool{}
		for _, p := range pkgs {
			seen[p.Name] = true
		}
		for _, p := range ParseRpmQA(out) {
			if seen[p.Name] {
				continue
			}
			seen[p.Name] = true
			pkgs = append(pkgs, p)
		}
	}
	return pkgs
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	if !vulnerabilityEngineEnabled {
		return nil, fmt.Errorf("%w: version-aware matcher is being rebuilt", core.ErrDisabled)
	}
	db := loadCVEs(cfg.SigpackDir)
	if len(db.Entries) == 0 {
		fmt.Println("  [!] No CVE database loaded")
		return nil, nil
	}
	pkgList := linuxPackages(ctx)
	fmt.Printf("  [i] %d packages x %d CVE groups\n", len(pkgList), len(db.Entries))

	findings := make([]core.Finding, 0)
	for _, pkg := range pkgList {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		nameLower := strings.ToLower(pkg.Name)
		for _, group := range db.Entries {
			if group.Pattern == kevPattern {
				// CISA KEV group: presence-based product match, no
				// version check (the feed carries none).
				for _, cve := range group.CVEs {
					if KevProductMatches(cve.AffectedVer, pkg.Name) {
						findings = append(findings,
							kevFinding(moduleName, pkg.Name, pkg.Version, cve))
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
					continue // no version info in DB entry
				}
				if !versionLT(UpstreamVersion(pkg.Version), affected) {
					continue // installed >= fixed threshold
				}
				risk := core.RiskMedium
				switch strings.ToUpper(cve.Severity) {
				case "CRITICAL":
					risk = core.RiskCritical
				case "HIGH":
					risk = core.RiskHigh
				}
				desc := fmt.Sprintf("%s (%s). %s",
					cve.Name, cve.Severity, truncate(cve.Description, 160))
				remediation := fmt.Sprintf("Update %s to >= %s.", pkg.Name, affected)
				if cve.KBFix != "" {
					desc += fmt.Sprintf(" Fix: %s.", cve.KBFix)
					remediation = fmt.Sprintf("Update %s to >= %s (%s).", pkg.Name, affected, cve.KBFix)
				}
				f := core.NewFinding(moduleName, risk,
					fmt.Sprintf("Vulnerable software: %s %s — %s", pkg.Name, pkg.Version, cve.ID),
					desc)
				f.Confidence = 65
				f.Details = map[string]any{
					"software": pkg.Name, "installed_version": pkg.Version,
					"fixed_version": affected, "cve": cve.ID,
					"cvss": fmt.Sprintf("%.1f", cve.CVSS),
				}
				f.MitreID = "T1203"
				f.Remediation = remediation
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}
