//go:build windows

// Package dns implements the DNS cache collector: malicious-domain IOC
// matching plus DGA and DNS-tunneling heuristics over the resolver cache.
package dns

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "dns_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// parseDisplayDNS extracts record names from `ipconfig /displaydns`.
func parseDisplayDNS(out string) []string {
	seen := map[string]bool{}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "Record Name") {
			continue
		}
		ci := strings.Index(line, ":")
		if ci < 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(line[ci+1:]))
		name = strings.TrimSuffix(name, ".")
		if name == "" || seen[name] {
			continue
		}
		if strings.HasSuffix(name, ".arpa") || name == "localhost" {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

// shannonEntropy over the SLD (second-level domain, no TLD).
func sldEntropy(domain string) float64 {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return 0
	}
	sld := parts[len(parts)-2]
	if sld == "" {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range sld {
		freq[r]++
	}
	n := float64(len(sld))
	ent := 0.0
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func ratios(sld string) (consonantRatio, digitRatio float64) {
	vowels := "aeiou"
	alpha, digits, cons := 0, 0, 0
	for _, c := range sld {
		switch {
		case strings.ContainsRune(vowels, c):
			alpha++
		case c >= 'a' && c <= 'z':
			alpha++
			cons++
		case c >= '0' && c <= '9':
			digits++
		}
	}
	total := len(sld)
	if total == 0 {
		return 0, 0
	}
	return float64(cons) / float64(total), float64(digits) / float64(total)
}

// isPotentialDGA ports the legacy combined heuristic.
func isPotentialDGA(domain string) bool {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return false
	}
	sld := parts[len(parts)-2]
	if len(sld) < 10 {
		return false
	}
	ent := sldEntropy(domain)
	cons, digits := ratios(sld)

	switch {
	case ent > 4.0 && len(sld) > 12:
		return true
	case ent > 3.5 && digits > 0.3:
		return true
	case ent > 3.8 && cons > 0.7:
		return true
	}
	return false
}

// isTunnelingIndicator: very long subdomain labels / total length.
func isTunnelingIndicator(domain string) bool {
	parts := strings.Split(domain, ".")
	if len(parts) < 3 {
		return false
	}
	for _, p := range parts[:len(parts)-2] {
		if len(p) > 50 {
			return true
		}
	}
	return len(domain) > 200
}

// fortitelemetry matches FortiClient per-install telemetry hosts
// (fct-<32hex>-<random>); long labels are by design, not tunneling.
var fortiTelemetry = regexp.MustCompile(`^fct-[0-9a-f]{16,}-[0-9a-z]{6,}`)

func classifyDNSName(name string, badDomains map[string]bool) *core.Finding {
	if badDomains[strings.ToLower(name)] {
		f := core.NewFinding(moduleName, core.RiskHigh,
			"Domain threat-intelligence set match in DNS cache: "+name,
			"The resolver cache contained an exact name listed in the local domain threat-intelligence set. Cache presence does not establish a network connection or intent.")
		f.EvidenceClass = core.EvidenceForensicTrace
		f.Confidence = 75
		f.Details = map[string]any{"domain": name, "source": "local domain IOC set"}
		f.MitreID = ""
		f.Remediation = "Preserve relevant cache and process evidence; identify the software or activity that resolved this name."
		return &f
	}

	if isPotentialDGA(name) {
		f := core.NewFinding(moduleName, core.RiskMedium,
			"Potential DGA domain in DNS cache: "+name,
			"Domain looks algorithmically generated (high entropy SLD).")
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 45
		f.Details = map[string]any{
			"domain":  name,
			"entropy": fmt.Sprintf("%.2f", sldEntropy(name)),
		}
		f.MitreID = "T1071.004"
		f.Remediation = "Verify the domain owner; investigate the resolving process."
		return &f
	}

	if !isTunnelingIndicator(name) {
		return nil
	}
	if fortiTelemetry.MatchString(strings.SplitN(name, ".", 2)[0]) {
		return nil
	}
	f := core.NewFinding(moduleName, core.RiskHigh,
		"Possible DNS tunneling: "+name,
		"Extremely long subdomain labels may represent data encoded into DNS queries.")
	f.EvidenceClass = core.EvidenceAnomaly
	f.Confidence = 60
	f.Details = map[string]any{"domain": name}
	f.MitreID = "T1071.004"
	f.Remediation = "Inspect DNS traffic volume to this domain."
	return &f
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	out, err := collectorutil.SystemCommand(ctx, "ipconfig.exe", "/displaydns").Output()
	if err != nil {
		return nil, fmt.Errorf("read DNS cache: %w", err)
	}
	names := parseDisplayDNS(string(out))
	fmt.Printf("  [i] %d cached DNS entries\n", len(names))
	if len(names) == 0 {
		return nil, nil
	}

	badDomains := collectorutil.LoadIOCFile(cfg.SigpackDir,
		"tp/bad_domains.txt")

	findings := make([]core.Finding, 0)
	reported := map[string]bool{}

	for _, name := range names {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		if reported[name] {
			continue
		}

		if f := classifyDNSName(name, badDomains); f != nil {
			reported[name] = true
			findings = append(findings, *f)
		}
	}
	return findings, nil
}
