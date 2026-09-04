package report

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func sampleReport() *Report {
	r := New("test", "windows", "TESTBOX")
	r.ScanID = "0123456789abcdef0123456789abcdef"
	r.Profile = "standard"
	r.Verdict = core.VerdictSuspicious
	r.Coverage = 72
	r.Findings = []core.Finding{
		mk("file_scanner", core.RiskCritical, "Malicious file: x.exe", "T1204.002"),
		mk("ports_scanner", core.RiskHigh, "Backdoor port 4444 open", "T1571"),
		mk("process_scanner", core.RiskMedium, "Encoded PowerShell command", "T1059.001"),
		mk("hosts_scanner", core.RiskInfo, "Ad-blocking hosts file", ""),
	}
	return r
}

func mk(module string, risk core.RiskLevel, title, mitre string) (f core.Finding) {
	f = core.NewFinding(module, risk, title, "desc")
	f.Confidence = 60
	f.MitreID = mitre
	return
}

func TestWriteHTMLSmoke(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.html")
	if err := sampleReport().WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)

	for _, marker := range []string{
		"Corvus Endpoint Report",
		`data-risk="CRITICAL"`,
		"Backdoor port 4444 open",
		"T1204.002",
		`stroke-dasharray="235`, // 72/100 * 326.7 ≈ 235.2 → %.0f → 235
		`id="q"`,
		`class="modgroup"`,           // module accordions
		`class="fcard"`,              // collapsible finding cards
		"expand all",                 // bulk controls
		"attack.mitre.org",           // technique links
		`id="fx-binary"`,             // binary rain canvas
		`class="bbadge"`,             // decorative binary chip
		"glassReveal",                // reveal animation
		"backdrop-filter",            // frosted glass surfaces
		"--glass:rgba(36,38,44,.55)", // theme token
		"prefers-reduced-motion",     // motion guard
		"document.hidden",            // rain pauses when tab hidden
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("html missing marker %q", marker)
		}
	}
	if strings.Contains(html, "<no value>") || strings.Contains(html, "{{") {
		t.Error("template leak detected")
	}
}

func TestDisplayFontEmbedded(t *testing.T) {
	css := displayFontCSS()
	i := strings.Index(css, "base64,")
	if i < 0 {
		t.Fatal("font css missing base64 payload")
	}
	payload := strings.TrimSuffix(css[i+len("base64,"):],
		") format('woff2');font-display:swap}")
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 4 || string(raw[:4]) != "wOF2" {
		t.Errorf("embedded font is not woff2 magic: %q", raw[:8])
	}

	p := filepath.Join(t.TempDir(), "r.html")
	if err := sampleReport().WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	html := string(data)
	for _, marker := range []string{
		"@font-face",
		"font-family:'Geist Pixel'",
		"data:font/woff2;base64,",
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("html missing marker %q", marker)
		}
	}
	if strings.Contains(html, "<no value>") || strings.Contains(html, "{{") {
		t.Error("template leak detected")
	}
}

func TestVerdictStyle(t *testing.T) {
	cases := map[core.Verdict]string{
		core.VerdictClean: "ok", core.VerdictInconclusive: "good",
		core.VerdictSuspicious: "warn", core.VerdictCompromised: "crit",
	}
	for verdict, want := range cases {
		if cls, _ := verdictStyle(verdict); cls != want {
			t.Errorf("verdictStyle(%s)=%s want %s", verdict, cls, want)
		}
	}
}

func TestBuildDataAggregation(t *testing.T) {
	d := buildData(sampleReport())
	if d.Critical != 1 || d.High != 1 || d.Medium != 1 || d.Info != 1 {
		t.Errorf("risk counts wrong: %+v", d)
	}
	if len(d.Groups) != 4 {
		t.Errorf("want 4 module groups, got %d", len(d.Groups))
	}
	// MITRE dedup: empty MitreID must not create a chip
	for _, m := range d.Mitres {
		if m.ID == "" {
			t.Error("empty MITRE id leaked into chips")
		}
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	if err := sampleReport().WriteJSON(p); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	s := string(data)
	if !strings.Contains(s, `"schema_version": "2.0"`) {
		t.Error("report v2 schema marker missing")
	}
	if !strings.Contains(s, `"findings": [`) || strings.Contains(s, `"findings": null`) {
		t.Error("JSON layout regression")
	}
}

func TestIncompleteEmptyReportDoesNotClaimClean(t *testing.T) {
	r := New("test", "linux", "TESTBOX")
	r.Verdict = core.VerdictInconclusive
	r.Complete = false
	p := filepath.Join(t.TempDir(), "incomplete.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	if strings.Contains(html, "system looks clean") || !strings.Contains(html, "scan was incomplete") {
		t.Fatal("incomplete report presented as clean")
	}
}
