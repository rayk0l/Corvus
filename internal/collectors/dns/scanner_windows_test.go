//go:build windows

package dns

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestParseDisplayDNS(t *testing.T) {
	sample := `
    Record Name. . . . . : example.com.
    Record Type. . . . . : 1

    Record Name. . . . . : mail.example.com
    Record Type. . . . . : 1

    Record Name. . . . . : _msdcs.corp.local.
    Record Type. . . . . : 33
`
	names := parseDisplayDNS(sample)
	want := []string{"example.com", "mail.example.com", "_msdcs.corp.local"}
	if len(names) != len(want) {
		t.Fatalf("got %v want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("names[%d]=%q want %q", i, names[i], want[i])
		}
	}
}

func TestDGADetection(t *testing.T) {
	cases := map[string]bool{
		"xjqzpvdrthwlmkue.com":    true, // long, high entropy
		"qw7zp8dr4hw1mk2ue9x.com": true, // digit-heavy
		"google.com":              false,
		"microsoft":               false, // no TLD
		"ab.cd":                   false, // sld too short
	}
	for domain, want := range cases {
		if got := isPotentialDGA(domain); got != want {
			t.Errorf("isPotentialDGA(%q)=%v want %v", domain, got, want)
		}
	}
}

func TestTunnelingIndicator(t *testing.T) {
	tun := "a9f3k2p7q8z5m1n4b6v0c9x8z7e5r3t2y1u0i9o8p7l6k5j4h3g2f1d0s.example.com"
	ok := "mail.google.com"
	if !isTunnelingIndicator(tun) {
		t.Error("long-label domain should be flagged as tunneling")
	}
	if isTunnelingIndicator(ok) {
		t.Error("benign domain must not flag")
	}
}

func TestEntropy(t *testing.T) {
	if e := sldEntropy("google.com"); e > 3.0 {
		t.Errorf("google SLD entropy should be low, got %.2f", e)
	}
	if e := sldEntropy("xjqzpvdrthwlmkue.com"); e < 3.8 {
		t.Errorf("random SLD entropy should be high, got %.2f", e)
	}
}

func TestDomainIOCMatchReportsCacheObservationOnly(t *testing.T) {
	f := classifyDNSName("observed.example", map[string]bool{"observed.example": true})
	if f == nil {
		t.Fatal("expected exact IOC-set match")
	}
	if f.EvidenceClass != core.EvidenceAnomaly || f.Risk != core.RiskHigh || f.Confidence != 60 {
		t.Fatalf("IOC cache semantics=%s/%s/%d, want ANOMALY/HIGH/60", f.EvidenceClass, f.Risk, f.Confidence)
	}
	if f.Kind != "dns.threat_intel_cache_name" {
		t.Errorf("Kind = %q", f.Kind)
	}
	if f.Details["indicator_list"] != "tp/bad_domains.txt" {
		t.Errorf("indicator_list = %v", f.Details["indicator_list"])
	}
	if err := f.Validate(); err != nil {
		t.Errorf("finding invalid: %v", err)
	}
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	for _, unsupported := range []string{"known malicious domain", "c2", "outbound", "contacted", "block the domain", "connected"} {
		if strings.Contains(text, unsupported) {
			t.Errorf("cache-only observation contains unsupported %q claim: %s", unsupported, text)
		}
	}
	if classifyDNSName("unlisted.example", map[string]bool{"observed.example": true}) != nil {
		t.Error("unlisted ordinary name must not produce a finding")
	}
}

// A single cache-name reputation match on an otherwise complete scan must
// stay visible without turning the endpoint assessment SUSPICIOUS.
func TestDomainIOCMatchAloneDoesNotDriveVerdict(t *testing.T) {
	findings, err := classifyDNSCache(context.Background(),
		[]string{"observed.example"},
		map[string][]string{"observed.example": {"203.0.113.10"}},
		map[string]bool{"observed.example": true})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%v err=%v, want one finding", findings, err)
	}
	got := core.Assess([]core.Result{{
		Scanner: moduleName, Status: core.StatusSuccess, Required: true,
		AssessmentCoverageSufficient: true, Findings: findings,
	}}, true, false)
	if got.Verdict != core.VerdictNoIndicators {
		t.Fatalf("verdict = %s, want %s", got.Verdict, core.VerdictNoIndicators)
	}
}

const hostsBlocklistDisplayDNS = `
    blocked-one.example
    ----------------------------------------
    Record Name . . . . . : blocked-one.example
    Record Type . . . . . : 1
    Time To Live  . . . . : 86400
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 0.0.0.0

    blocked-two.example
    ----------------------------------------
    Record Name . . . . . : blocked-two.example
    Record Type . . . . . : 28
    Time To Live  . . . . : 86400
    Data Length . . . . . : 16
    Section . . . . . . . : Answer
    AAAA Record . . . . . : ::

    Record Name . . . . . : blocked-two.example
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 127.0.0.1

    resolved.example
    ----------------------------------------
    Record Name . . . . . : resolved.example
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 203.0.113.7

    Record Name . . . . . : resolved.example
    Record Type . . . . . : 28
    Section . . . . . . . : Answer
    AAAA Record . . . . . : 2001:db8::7

    alias.example
    ----------------------------------------
    Record Name . . . . . : alias.example
    Record Type . . . . . : 5
    Section . . . . . . . : Answer
    CNAME Record  . . . . : edge.cdn.example

    Record Name . . . . . : edge.cdn.example
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 0.0.0.0

    mixed.example
    ----------------------------------------
    Record Name . . . . . : mixed.example
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 0.0.0.0

    Record Name . . . . . : mixed.example
    Record Type . . . . . : 1
    Section . . . . . . . : Answer
    A (Host) Record . . . : 198.51.100.4
`

func TestParseDisplayDNSRecordsAssociatesAddresses(t *testing.T) {
	names, addrs := parseDisplayDNSRecords(hostsBlocklistDisplayDNS)
	want := []string{"blocked-one.example", "blocked-two.example", "resolved.example", "alias.example", "edge.cdn.example", "mixed.example"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", names, want)
	}
	if got := strings.Join(addrs["resolved.example"], ","); got != "203.0.113.7,2001:db8::7" {
		t.Errorf("resolved.example addrs = %q (IPv6 must survive the ':' split)", got)
	}
	if got := strings.Join(addrs["blocked-two.example"], ","); got != "::,127.0.0.1" {
		t.Errorf("blocked-two.example addrs = %q", got)
	}
	if len(addrs["alias.example"]) != 0 {
		t.Errorf("CNAME alias must not inherit the target's address: %v", addrs["alias.example"])
	}
}

// Benign case: a hosts-file blocklist preloads listed names into the cache
// with 0.0.0.0/::/loopback answers. They become one CONTEXT summary, not one
// ANOMALY each. Listed names with a routable answer, a mixed answer, or no
// address of their own (CNAME alias) still produce the ANOMALY finding.
func TestSinkholedIOCNamesBecomeOneContextSummary(t *testing.T) {
	names, addrs := parseDisplayDNSRecords(hostsBlocklistDisplayDNS)
	bad := map[string]bool{}
	for _, n := range names {
		bad[n] = true
	}
	findings, err := classifyDNSCache(context.Background(), names, addrs, bad)
	if err != nil {
		t.Fatal(err)
	}
	anomalies := map[string]bool{}
	var summaries []core.Finding
	for _, f := range findings {
		switch f.Kind {
		case "dns.threat_intel_cache_name":
			anomalies[f.Details["domain"].(string)] = true
		case "dns.threat_intel_cache_name_sinkholed":
			summaries = append(summaries, f)
		default:
			t.Errorf("unexpected finding kind %q", f.Kind)
		}
	}
	for _, n := range []string{"resolved.example", "alias.example", "mixed.example"} {
		if !anomalies[n] {
			t.Errorf("%s must remain an IOC anomaly finding", n)
		}
	}
	for _, n := range []string{"blocked-one.example", "blocked-two.example", "edge.cdn.example"} {
		if anomalies[n] {
			t.Errorf("sinkholed %s must not be reported as an anomaly", n)
		}
	}
	if len(summaries) != 1 {
		t.Fatalf("want one sinkhole summary, got %d", len(summaries))
	}
	s := summaries[0]
	if s.EvidenceClass != core.EvidenceContext || s.Risk != core.RiskInfo {
		t.Errorf("summary semantics = %s/%s, want CONTEXT/INFO", s.EvidenceClass, s.Risk)
	}
	if s.Details["count"] != 3 {
		t.Errorf("summary count = %v, want 3", s.Details["count"])
	}
	if err := s.Validate(); err != nil {
		t.Errorf("summary invalid: %v", err)
	}
	text := strings.ToLower(s.Title + " " + s.Description + " " + s.Remediation)
	for _, unsupported := range []string{"malicious", "c2", "contacted", "blocked an attack"} {
		if strings.Contains(text, unsupported) {
			t.Errorf("sinkhole summary contains unsupported %q claim", unsupported)
		}
	}
}

func TestSinkholeSummarySampleIsBounded(t *testing.T) {
	var names []string
	addrs := map[string][]string{}
	bad := map[string]bool{}
	for i := 0; i < maxSinkholeSample+15; i++ {
		n := fmt.Sprintf("blocked%03d.example", i)
		names = append(names, n)
		addrs[n] = []string{"0.0.0.0"}
		bad[n] = true
	}
	findings, err := classifyDNSCache(context.Background(), names, addrs, bad)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%d err=%v, want exactly one summary", len(findings), err)
	}
	if got := findings[0].Details["count"]; got != maxSinkholeSample+15 {
		t.Errorf("count = %v", got)
	}
	if got := len(findings[0].Details["sample"].([]string)); got != maxSinkholeSample {
		t.Errorf("sample size = %d, want %d", got, maxSinkholeSample)
	}
}

func TestClassifyDNSCacheHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := classifyDNSCache(ctx, []string{"a.example"}, nil, map[string]bool{"a.example": true})
	if err == nil {
		t.Fatal("cancelled context must surface an error, not a reassuring empty result")
	}
}

func TestIsSinkholeOnly(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0":         true,
		"::":              true,
		"127.0.0.1":       true,
		"127.10.0.1":      true,
		"::1":             true,
		"10.0.0.5":        false, // private block pages and internal hosts are not sinkholes
		"0.0.0.0,8.8.8.8": false,
		"":                false,
	}
	for in, want := range cases {
		var addrs []string
		if in != "" {
			addrs = strings.Split(in, ",")
		}
		if got := isSinkholeOnly(addrs); got != want {
			t.Errorf("isSinkholeOnly(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestFortiTelemetryProducesNoSecurityFinding(t *testing.T) {
	name := "fct-0123456789abcdef0123456789abcdef-longtelemetrylabel.example.com"
	if !isTunnelingIndicator(name) {
		t.Fatal("fixture must exercise long-label tunneling heuristic")
	}
	if f := classifyDNSName(name, map[string]bool{}); f != nil {
		t.Fatalf("known Forti telemetry produced finding: %+v", f)
	}
}

// Synthetic localized output: dot-leader field lines whose labels are not
// English. The labels are illustrative, not verified Windows strings; the
// guard depends only on the dot-leader shape.
const localizedDisplayDNS = `
Windows IP Yapılandırması

    example.com
    ----------------------------------------
    Kayıt Adı . . . . . . : example.com
    Kayıt Türü. . . . . . : 1
    Yaşam Süresi  . . . . : 120
    Veri Uzunluğu . . . . : 4
    Bölüm . . . . . . . . : Yanıt
    A (Ana Bilgisayar) Kaydı  . . : 93.184.216.34
`

func TestReadDisplayDNSRejectsUnrecognizedLabels(t *testing.T) {
	names, _, err := readDisplayDNS(localizedDisplayDNS)
	if err == nil {
		t.Fatalf("unrecognized labels must fail visibly, got names=%v and no error", names)
	}
	if !strings.Contains(err.Error(), "not assessed") {
		t.Errorf("error must say the cache was not assessed: %v", err)
	}
}

func TestReadDisplayDNSAcceptsEmptyCache(t *testing.T) {
	for name, out := range map[string]string{
		"english header": "\r\nWindows IP Configuration\r\n\r\n",
		"other header":   "\nWindows IP Yapılandırması\n\n",
		"no output":      "",
	} {
		names, _, err := readDisplayDNS(out)
		if err != nil || len(names) != 0 {
			t.Errorf("%s: names=%v err=%v, want empty cache without error", name, names, err)
		}
	}
}

func TestReadDisplayDNSParsesEnglishOutput(t *testing.T) {
	names, addrs, err := readDisplayDNS(hostsBlocklistDisplayDNS)
	if err != nil || len(names) == 0 || len(addrs["resolved.example"]) != 2 {
		t.Fatalf("names=%v addrs=%v err=%v", names, addrs, err)
	}
	crlf := strings.ReplaceAll(hostsBlocklistDisplayDNS, "\n", "\r\n")
	if names, _, err := readDisplayDNS(crlf); err != nil || len(names) == 0 {
		t.Fatalf("CRLF output: names=%v err=%v", names, err)
	}
}

func TestCacheFindingsCarrySnapshotTimeNotLookupTime(t *testing.T) {
	findings, err := classifyDNSCache(context.Background(), []string{"observed.example"}, nil,
		map[string]bool{"observed.example": true})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	snapshot := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	stampCacheSnapshot(findings, snapshot)
	f := findings[0]
	if f.ObservedAt == nil || !f.ObservedAt.Equal(snapshot) {
		t.Fatalf("observed_at = %v", f.ObservedAt)
	}
	if semantics, _ := f.Details["time_semantics"].(string); !strings.Contains(semantics, "not the lookup time") {
		t.Fatalf("time_semantics = %q", semantics)
	}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
}
