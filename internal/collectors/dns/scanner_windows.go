//go:build windows

// Package dns implements the DNS cache collector: malicious-domain IOC
// matching plus DGA and DNS-tunneling heuristics over the resolver cache.
package dns

import (
	"context"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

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
	names, _ := parseDisplayDNSRecords(out)
	return names
}

// parseDisplayDNSRecords extracts unique record names in output order and,
// per name, the A/AAAA addresses listed under that name's records. CNAME
// targets appear as their own record names, so an alias carries no address.
func parseDisplayDNSRecords(out string) ([]string, map[string][]string) {
	seen := map[string]bool{}
	addrs := map[string][]string{}
	var names []string
	current := ""
	for _, line := range strings.Split(out, "\n") {
		label, value, ok := splitDisplayDNSLine(line)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(label, "Record Name"):
			name := strings.TrimSuffix(strings.ToLower(value), ".")
			current = ""
			if name == "" || strings.HasSuffix(name, ".arpa") || name == "localhost" {
				continue
			}
			current = name
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		case current != "" && (strings.HasPrefix(label, "A (Host) Record") || strings.HasPrefix(label, "AAAA Record")):
			if ip := net.ParseIP(value); ip != nil {
				addrs[current] = append(addrs[current], ip.String())
			}
		}
	}
	return names, addrs
}

// splitDisplayDNSLine splits "Label . . . : value". The " : " separator is
// preferred because IPv6 values contain ':'.
func splitDisplayDNSLine(line string) (label, value string, ok bool) {
	line = strings.TrimSpace(line)
	i := strings.Index(line, " : ")
	sep := 3
	if i < 0 {
		i = strings.Index(line, ":")
		sep = 1
	}
	if i < 0 {
		return "", "", false
	}
	return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+sep:]), true
}

// isSinkholeOnly reports whether every cached address is a non-routable
// block answer (0.0.0.0, ::, loopback). Hosts-file blocklists and DNS
// filters answer blocked names this way. No address (e.g. CNAME-only alias)
// is not a sinkhole.
func isSinkholeOnly(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil || !(ip.IsUnspecified() || ip.IsLoopback()) {
			return false
		}
	}
	return true
}

// readDisplayDNS parses ipconfig output and refuses to report an empty
// cache when record fields are present but none could be read. The error
// makes the collector fail visibly instead of succeeding with no evidence.
func readDisplayDNS(out string) ([]string, map[string][]string, error) {
	names, addrs := parseDisplayDNSRecords(out)
	if len(names) == 0 {
		if n := displayDNSFieldLines(out); n > 0 {
			return nil, nil, fmt.Errorf("read DNS cache: output has %d record field line(s) but no recognized %q label; the output format is not supported (possibly a localized Windows display language), so the cache was not assessed", n, "Record Name")
		}
	}
	return names, addrs, nil
}

// displayDNSFieldLines counts lines shaped like an ipconfig record field
// ("<label> . . . . : <value>"). ipconfig uses dot leaders in every display
// language, while the labels themselves are localized. An empty cache prints
// only a header with no such lines, so fields present with zero parsed
// names means the labels were not recognized, not that the cache is empty.
func displayDNSFieldLines(out string) int {
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, ":"); i > 0 && strings.Contains(line[:i], ". .") {
			n++
		}
	}
	return n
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
		// Observed: the resolver cache held a record for a name that exactly
		// matches the local domain IOC set. The cache does not show which
		// process resolved it, when, or whether any connection followed;
		// browser prefetch, link previews and mail/URL scanners resolve
		// names nobody visited. The list itself is an unvetted aggregate
		// without per-entry age. That is a reputation match, which the
		// evidence model keeps out of the verdict on its own: ANOMALY.
		// Risk stays HIGH (impact if the entry is accurate); confidence
		// reflects the list's provenance, not the exactness of the match.
		f := core.NewFinding(moduleName, core.RiskHigh,
			"Domain threat-intelligence set match in DNS cache: "+name,
			"The resolver cache contained an exact name listed in the local domain threat-intelligence set. Cache presence does not establish which process resolved the name, a network connection, or intent.")
		f.Kind = "dns.threat_intel_cache_name"
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 60
		f.Details = map[string]any{"domain": name, "source": "local domain IOC set", "indicator_list": "tp/bad_domains.txt"}
		f.MitreID = ""
		f.Remediation = "Verify the local intelligence entry; preserve relevant cache and process evidence and identify the software or activity that resolved this name."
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
	snapshotAt := time.Now().UTC()
	names, addrs, err := readDisplayDNS(string(out))
	if err != nil {
		return nil, err
	}
	fmt.Printf("  [i] %d cached DNS entries\n", len(names))
	if len(names) == 0 {
		return nil, nil
	}

	badDomains := collectorutil.LoadIOCFile(cfg.SigpackDir,
		"tp/bad_domains.txt")
	findings, err := classifyDNSCache(ctx, names, addrs, badDomains)
	stampCacheSnapshot(findings, snapshotAt)
	return findings, err
}

// stampCacheSnapshot records when the resolver cache was read. The cache does
// not expose when a name was looked up, so observed_at is the snapshot time
// and the finding says so explicitly.
func stampCacheSnapshot(findings []core.Finding, snapshotAt time.Time) {
	for i := range findings {
		observed := snapshotAt
		findings[i].ObservedAt = &observed
		if findings[i].Details == nil {
			findings[i].Details = map[string]any{}
		}
		findings[i].Details["source_command"] = "ipconfig.exe /displaydns"
		findings[i].Details["time_semantics"] = "resolver cache snapshot time; not the lookup time"
	}
}

// maxSinkholeSample bounds the names copied into the sinkhole summary.
const maxSinkholeSample = 20

// classifyDNSCache turns parsed cache names into findings. IOC-listed names
// whose cached answers are only sinkhole addresses are collected into one
// CONTEXT summary instead of one finding each: hosts-file blocklists are
// preloaded into the cache and can hold thousands of listed names that no
// software on the host ever looked up.
func classifyDNSCache(ctx context.Context, names []string, addrs map[string][]string, badDomains map[string]bool) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	reported := map[string]bool{}
	var sinkholed []string

	for _, name := range names {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		if reported[name] {
			continue
		}
		if badDomains[name] && isSinkholeOnly(addrs[name]) {
			reported[name] = true
			sinkholed = append(sinkholed, name)
			continue
		}
		if f := classifyDNSName(name, badDomains); f != nil {
			reported[name] = true
			findings = append(findings, *f)
		}
	}
	if len(sinkholed) > 0 {
		findings = append(findings, sinkholeSummary(sinkholed))
	}
	return findings, nil
}

func sinkholeSummary(names []string) core.Finding {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	sample := sorted
	if len(sample) > maxSinkholeSample {
		sample = sample[:maxSinkholeSample]
	}
	f := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("%d DNS cache name(s) in the domain threat-intelligence set resolve only to sinkhole addresses", len(names)),
		"These cached names match the local domain threat-intelligence set, but every cached address is 0.0.0.0, :: or loopback. This is consistent with hosts-file or DNS-filter blocking. Hosts-file entries are loaded into the cache without any lookup, so presence alone does not show that software on this host requested these names.")
	f.Kind = "dns.threat_intel_cache_name_sinkholed"
	f.EvidenceClass = core.EvidenceContext
	f.Confidence = 60
	f.Details = map[string]any{
		"count":          len(names),
		"sample":         sample,
		"source":         "local domain IOC set",
		"indicator_list": "tp/bad_domains.txt",
		"answer_type":    "sinkhole (unspecified or loopback address)",
	}
	f.Remediation = "Confirm the hosts-file or DNS-filter policy that produces these answers. If a filter logs blocked lookups, review it for the requesting process."
	return f
}
