// Package hosts implements the hosts file tampering collector.
//
// Faithful port of legacy-python/src/scanners/hosts_scanner.py — the four
// checks and their thresholds are preserved so golden-file parity tests
// against the Python reference stay meaningful:
//
//  1. Protected-domain redirects (CRITICAL/HIGH)
//  2. Security vendor domains blocked (CRITICAL, aggregated)
//  3. Excessive non-adblock entries (MEDIUM, aggregated)
//  4. Large adblock-only hosts file (INFO — user's ad blocker)
package hosts

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "hosts_scanner"

// defaultEntries are the stock entries every OS ships with.
var defaultEntries = map[[2]string]bool{
	{"127.0.0.1", "localhost"}: true,
	{"::1", "localhost"}:       true,
}

// protectedDomains must never be redirected in a healthy hosts file.
var protectedDomains = map[string]bool{
	// Microsoft
	"microsoft.com": true, "www.microsoft.com": true,
	"windowsupdate.com": true, "www.windowsupdate.com": true,
	"update.microsoft.com": true, "download.microsoft.com": true,
	"windows.com": true, "login.microsoftonline.com": true,
	"login.live.com": true, "outlook.com": true,
	// Google
	"google.com": true, "www.google.com": true,
	"accounts.google.com": true, "gmail.com": true,
	// Certificate authorities
	"digicert.com": true, "letsencrypt.org": true, "verisign.com": true,
	// Payments
	"paypal.com": true, "www.paypal.com": true,
}

// majorProtected are the few domains whose mere BLOCKING (redirect to an
// adblock sink) is already HIGH — breaking Windows Update or Google login
// is a classic malware defence, not an ad blocker's doing.
var majorProtected = map[string]bool{
	"microsoft.com": true, "windowsupdate.com": true,
	"update.microsoft.com": true, "google.com": true,
	"accounts.google.com": true,
}

// securityVendorDomains blocked en masse => anti-AV behaviour.
var securityVendorDomains = map[string]bool{
	"avast.com": true, "avg.com": true, "kaspersky.com": true,
	"malwarebytes.com": true, "norton.com": true, "symantec.com": true,
	"eset.com": true, "bitdefender.com": true, "mcafee.com": true,
	"sophos.com": true, "trendmicro.com": true,
}

const (
	excessiveEntriesThreshold = 50

	// adblockTargets: redirects here are the signature of ad-blocking
	// host lists, which routinely contain thousands of benign entries.
	adblockTarget0 = "0.0.0.0"
	adblockTarget1 = "127.0.0.1"
	adblockTarget2 = "::1"
)

func isAdblockTarget(ip string) bool {
	return ip == adblockTarget0 || ip == adblockTarget1 || ip == adblockTarget2
}

// Scanner implements core.Scanner.
type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }

func (s *Scanner) Heavy() bool { return false }

// hostsPath resolves the platform-specific hosts file location.
func hostsPath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

type entry struct {
	ip       string
	hostname string
	line     int
}

// parse reads the hosts file into individual (ip, hostname) pairs.
func parse(path string) ([]entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []entry
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, host := range fields[1:] {
			entries = append(entries, entry{
				ip:       strings.ToLower(fields[0]),
				hostname: strings.ToLower(host),
				line:     lineNo,
			})
		}
	}
	return entries, sc.Err()
}

// matchesProtected reports hostname == d or a subdomain of d.
func matchesProtected(hostname, d string) bool {
	return hostname == d || strings.HasSuffix(hostname, "."+d)
}

// Scan runs all four checks against the local hosts file.
func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	path := hostsPath()
	entries, err := parse(path)
	if err != nil {
		return nil, fmt.Errorf("read hosts file: %w", err)
	}
	var nonDefault []entry
	for _, e := range entries {
		if !defaultEntries[[2]string{e.ip, e.hostname}] {
			nonDefault = append(nonDefault, e)
		}
	}
	if len(nonDefault) == 0 {
		return nil, nil
	}

	findings := make([]core.Finding, 0, 4)

	// ---- Check 1: protected-domain redirects ----
	for _, e := range nonDefault {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		for domain := range protectedDomains {
			if !matchesProtected(e.hostname, domain) {
				continue
			}
			switch {
			case isAdblockTarget(e.ip):
				if majorProtected[domain] {
					f := core.NewFinding(moduleName, core.RiskHigh,
						"Critical domain blocked in hosts: "+e.hostname,
						"'"+e.hostname+"' is redirected to "+e.ip+
							". This may prevent Windows updates or access to critical services.")
					f.Confidence = 85
					f.EvidenceClass = core.EvidencePosture
					f.Details = map[string]any{
						"hostname": e.hostname, "redirected_to": e.ip,
						"hosts_file": path, "line": e.line,
					}
					f.MitreID = "T1565.001"
					f.Remediation = "Preserve the hosts file and verify whether this redirect is authorized; use approved configuration recovery if it is not."
					findings = append(findings, f)
				}
			default:
				f := core.NewFinding(moduleName, core.RiskHigh,
					"Protected domain redirected in hosts: "+e.hostname+" -> "+e.ip,
					"'"+e.hostname+"' is redirected to "+e.ip+" by a hosts-file entry; this configuration does not establish who created it or why.")
				f.Confidence = 75
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{
					"hostname": e.hostname, "redirected_to": e.ip,
					"hosts_file": path, "line": e.line,
				}
				f.MitreID = "T1565.001"
				f.Remediation = "Preserve the hosts file, verify the redirect's owner and purpose, and compare it with approved endpoint configuration."
				findings = append(findings, f)
			}
			break // inner loop only — one protected-domain hit per entry
		}
	}

	// ---- Check 2: security vendor domains blocked (aggregated) ----
	var blockedSecurity []string
	for _, e := range nonDefault {
		for vendor := range securityVendorDomains {
			if matchesProtected(e.hostname, vendor) {
				blockedSecurity = append(blockedSecurity, e.hostname)
				break
			}
		}
	}
	if len(blockedSecurity) > 0 {
		sample := blockedSecurity
		if len(sample) > 20 {
			sample = sample[:20]
		}
		f := core.NewFinding(moduleName, core.RiskCritical,
			"Security vendor domains blocked",
			"Antivirus/security vendor domains are redirected in the hosts file, which may prevent access to security services regardless of who configured the entries.")
		f.Confidence = 80
		f.EvidenceClass = core.EvidencePosture
		f.Details = map[string]any{
			"blocked_domains": strings.Join(sample, ", "),
			"count":           len(blockedSecurity),
			"hosts_file":      path,
		}
		f.MitreID = "T1562.001"
		f.Remediation = "Preserve the hosts file and verify the redirects against approved policy; investigate their origin and endpoint activity."
		findings = append(findings, f)
	}

	// ---- Check 3: excessive non-adblock entries ----
	var nonAdblock []entry
	for _, e := range nonDefault {
		if !isAdblockTarget(e.ip) {
			nonAdblock = append(nonAdblock, e)
		}
	}
	if len(nonAdblock) > 10 {
		var samples []string
		for i, e := range nonAdblock {
			if i == 10 {
				break
			}
			samples = append(samples, e.hostname+"->"+e.ip)
		}
		f := core.NewFinding(moduleName, core.RiskMedium,
			"Unusual hosts entries",
			"Multiple domains are redirected to non-standard IPs. "+
				"Review these entries for potential DNS hijacking.")
		f.Confidence = 60
		f.EvidenceClass = core.EvidenceAnomaly
		f.Details = map[string]any{
			"non_standard_count": len(nonAdblock),
			"sample_entries":     strings.Join(samples, "; "),
			"hosts_file":         path,
		}
		f.MitreID = "T1565.001"
		f.Remediation = "Preserve and review the hosts file, then verify unknown entries against approved configuration."
		findings = append(findings, f)
	}

	// ---- Check 4: large adblock-only hosts file (benign but notable) ----
	if len(nonDefault) > excessiveEntriesThreshold && len(findings) == 0 {
		adblockCount := 0
		for _, e := range nonDefault {
			if isAdblockTarget(e.ip) {
				adblockCount++
			}
		}
		if adblockCount > excessiveEntriesThreshold {
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Ad-blocking hosts file detected",
				"The hosts file contains many ad-blocking entries. "+
					"This is typically intentional but verify it was configured by you.")
			f.Confidence = 40
			f.Details = map[string]any{
				"total_entries":   len(nonDefault),
				"adblock_entries": adblockCount,
				"hosts_file":      path,
			}
			findings = append(findings, f)
		}
	}

	return findings, nil
}
