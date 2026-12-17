package report

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func sampleReport() *Report {
	r := New("test", "windows", "TESTBOX")
	r.ScanID = "0123456789abcdef0123456789abcdef"
	r.Profile = "standard"
	r.Verdict = core.VerdictSuspiciousActivity
	r.Coverage = 72
	confirmed := mk("file_scanner", core.RiskCritical, "Malicious file: x.exe", "T1204.002")
	confirmed.EvidenceClass = core.EvidenceConfirmedIndicator
	behavior := mk("process_scanner", core.RiskMedium, "Encoded PowerShell command", "T1059.001")
	behavior.EvidenceClass = core.EvidenceMaliciousBehavior // explicit: module defaults are ANOMALY
	r.Findings = []core.Finding{
		confirmed,
		mk("port_scanner", core.RiskHigh, "Backdoor port 4444 open", "T1571"),
		behavior,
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
		"Corvus First Response Report",
		`data-risk="CRITICAL"`,
		"Confirmed indicator",
		"Malicious behavior",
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

func TestAssessmentSummaryKeepsNarrativeOutOfCollectorStatusGrid(t *testing.T) {
	r := sampleReport()
	r.Collectors = []core.Result{{Scanner: "file_scanner", Required: true, Status: core.StatusPartial}}
	p := filepath.Join(t.TempDir(), "summary.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	start := strings.Index(html, `<section class="summarysection"`)
	end := strings.Index(html, `</section>`)
	if start < 0 || end < start {
		t.Fatal("assessment summary section missing")
	}
	summary := html[start:end]
	if strings.Contains(summary, `class="statusitem"`) || strings.Contains(summary, `class="statusgrid"`) {
		t.Fatal("narrative summary reused the narrow collector status grid")
	}
	if strings.Count(summary, `<article class="summarycard`) != 3 ||
		!strings.Contains(summary, "file_scanner: partial") ||
		!strings.Contains(summary, "Malicious file: x.exe") {
		t.Fatal("assessment narrative was not rendered in the three summary cards")
	}
}

func TestHTMLIncludesNarrowFindingSummaryLayout(t *testing.T) {
	p := filepath.Join(t.TempDir(), "narrow.html")
	if err := sampleReport().WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	for _, marker := range []string{
		"@media (max-width:480px){",
		".fcard>summary{align-items:flex-start;flex-wrap:wrap}",
		".ftitle{flex:1 0 100%}",
		".fconf{margin-left:0}",
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("rendered HTML missing narrow-layout rule %q", marker)
		}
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

func TestCoverageRingHasDefaultArcColor(t *testing.T) {
	if !strings.Contains(cssBlock, ".ring .arc{fill:none;stroke:var(--ok)") {
		t.Fatal("coverage ring arc has no default stroke color")
	}
}

func TestVerdictStyle(t *testing.T) {
	cases := map[core.Verdict]struct {
		class string
		label string
	}{
		core.VerdictNoIndicators:       {class: "ok", label: "No indicators"},
		core.VerdictSuspiciousActivity: {class: "warn", label: "Suspicious activity"},
		core.VerdictLikelyCompromised:  {class: "crit", label: "Likely compromised"},
		core.VerdictCompromised:        {class: "crit", label: "Compromised"},
		core.VerdictInconclusive:       {class: "warn", label: "Görünürlük sınırlı"},
		core.VerdictLimitedVisibility:  {class: "warn", label: "Görünürlük sınırlı"},
	}
	for verdict, want := range cases {
		if class, label := verdictStyle(verdict); class != want.class || label != want.label {
			t.Errorf("verdictStyle(%s)=(%q, %q), want (%q, %q)", verdict, class, label, want.class, want.label)
		}
	}
}

func TestBuildDataAggregation(t *testing.T) {
	d := buildData(sampleReport())
	if d.Confirmed != 1 || d.Behavior != 1 || d.Trace != 0 || d.Supporting != 2 {
		t.Errorf("evidence counts wrong: %+v", d)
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

func TestBuildDataOrdersFindingsByEvidenceWithinModule(t *testing.T) {
	r := New("test", "windows", "TESTBOX")
	anomaly := mk("same_module", core.RiskHigh, "High anomaly", "")
	anomaly.EvidenceClass = core.EvidenceAnomaly
	trace := mk("same_module", core.RiskMedium, "Medium forensic trace", "")
	trace.EvidenceClass = core.EvidenceForensicTrace
	r.Findings = []core.Finding{anomaly, trace}

	d := buildData(r)
	if len(d.Groups) != 1 || len(d.Groups[0].Findings) != 2 {
		t.Fatalf("groups = %+v, want one group with two findings", d.Groups)
	}
	if got := d.Groups[0].Findings; got[0].Title != "Medium forensic trace" || got[1].Title != "High anomaly" {
		t.Fatalf("finding order = [%q, %q], want forensic trace before anomaly", got[0].Title, got[1].Title)
	}
}

func TestBuildDataOrdersGroupsLexicographicallyByEvidenceCounts(t *testing.T) {
	tests := []struct {
		name           string
		preferredClass core.EvidenceClass
		lowerClass     core.EvidenceClass
	}{
		{
			name:           "one confirmed indicator before ten malicious behaviors",
			preferredClass: core.EvidenceConfirmedIndicator,
			lowerClass:     core.EvidenceMaliciousBehavior,
		},
		{
			name:           "one malicious behavior before ten forensic traces",
			preferredClass: core.EvidenceMaliciousBehavior,
			lowerClass:     core.EvidenceForensicTrace,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := New("test", "windows", "TESTBOX")
			preferred := mk("preferred", core.RiskInfo, "Preferred evidence", "")
			preferred.EvidenceClass = tt.preferredClass
			r.Findings = append(r.Findings, preferred)
			for i := 0; i < 10; i++ {
				lower := mk("lower", core.RiskCritical, "Lower-priority evidence", "")
				lower.EvidenceClass = tt.lowerClass
				r.Findings = append(r.Findings, lower)
			}

			d := buildData(r)
			if len(d.Groups) != 2 || d.Groups[0].Name != "preferred" {
				t.Fatalf("group order=%v, want higher-priority evidence count first", d.Groups)
			}
		})
	}
}

func TestWriteJSONRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	if err := sampleReport().WriteJSON(p); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	s := string(data)
	if !strings.Contains(s, `"schema_version": "3.4"`) {
		t.Error("report v3.4 schema marker missing")
	}
	if !strings.Contains(s, `"findings": [`) || strings.Contains(s, `"findings": null`) {
		t.Error("JSON layout regression")
	}
}

func TestLimitedVisibilityReportShowsStopAndActions(t *testing.T) {
	r := sampleReport()
	r.Verdict = core.VerdictLimitedVisibility
	r.Complete = false
	r.StopReason = "resource_pressure"
	r.ResourceThrottleEvents = 2
	r.ScanScope.FileRootPolicy = "fixed_drive_letters"
	r.ScanScope.FileRootExclusions = map[string]int{"network": 1, "removable": 2}
	r.Findings[0].RecommendedActions = []string{"Verify this specific observation."}
	p := filepath.Join(t.TempDir(), "r.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"Görünürlük sınırlı", "sustained resource pressure", "Resource throttling: 2 adjustment(s)", "fixed local drive letters", "1 network, 2 removable", "Verify this specific observation.", "actionbox"} {
		if !strings.Contains(s, want) {
			t.Fatalf("HTML missing %q", want)
		}
	}
}

func TestWriteJSONPreservesAssessmentCoverageSufficiency(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	r := sampleReport()
	r.Collectors = []core.Result{{
		Scanner: "process_scanner", Status: core.StatusPartial, Required: true,
		AssessmentCoverageSufficient: true,
	}}
	if err := r.WriteJSON(p); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"assessment_coverage_sufficient": true`) {
		t.Fatalf("assessment sufficiency missing from report: %s", data)
	}
}

func TestWriteJSONPreservesFileScanMetrics(t *testing.T) {
	p := filepath.Join(t.TempDir(), "metrics.json")
	r := sampleReport()
	r.Collectors = []core.Result{{
		Scanner: "file_scanner", Status: core.StatusSuccess, Required: true,
		Metrics: &core.CollectorMetrics{FileScan: &core.FileScanMetrics{
			DiscoveryCompleted:     true,
			AnalysisCompleted:      true,
			FilesDiscovered:        12,
			FilesConsidered:        4,
			FilesHashed:            4,
			YARABuildAvailable:     true,
			YARAEnabled:            true,
			YARAExecutableSource:   "adjacent",
			YARAExecutableVersion:  "4.5.8",
			YARAExecutableSHA256:   strings.Repeat("a", 64),
			YARARulesLoaded:        7,
			YARAProcessInvocations: 4,
			YARAExitCodes:          map[string]int{"0": 3, "7": 1},
			YARAStderr:             "sidecar failure",
			FileSkipReasons:        map[string]int{"unsupported_type": 8},
			DirectorySkipReasons:   map[string]int{},
		}},
	}}
	if err := r.WriteJSON(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{
		`"files_discovered": 12`, `"files_considered": 4`, `"files_hashed": 4`,
		`"yara_enabled": true`, `"yara_executable_source": "adjacent"`, `"yara_executable_version": "4.5.8"`,
		`"yara_rules_loaded": 7`, `"yara_process_invocations": 4`, `"7": 1`, `"yara_stderr": "sidecar failure"`, `"unsupported_type": 8`,
	} {
		if !strings.Contains(string(raw), marker) {
			t.Errorf("metrics JSON missing %s: %s", marker, raw)
		}
	}
}

func TestFileScanMetricRowsExposeYARASidecarExecution(t *testing.T) {
	rows := fileScanMetricRows(&core.FileScanMetrics{
		YARAEnabled: true, YARARulesLoaded: 68, YARASourceFilesLoaded: 5,
		YARAExecutableSource: "adjacent", YARAExecutableVersion: "4.5.8",
		YARAExecutableSHA256: strings.Repeat("a", 64), YARAProcessInvocations: 12,
		YARAExitCodes: map[string]int{"0": 11, "7": 1}, YARAStderr: "isolated failure",
	})
	var rendered strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&rendered, "%s=%s\n", row.Key, row.Val)
	}
	text := rendered.String()
	for _, marker := range []string{"4.5.8", "adjacent", "12 invocations", "exit 0=11", "exit 7=1", "isolated failure"} {
		if !strings.Contains(text, marker) {
			t.Errorf("YARA metric rows missing %q: %s", marker, text)
		}
	}
}

func TestFileScanMetricRowsDistinguishWholeFileSkipsFromStageFailures(t *testing.T) {
	rows := fileScanMetricRows(&core.FileScanMetrics{
		FilesSkipped:      3,
		FileSkipReasons:   map[string]int{"hash_read_error": 2},
		YARAExitCodes:     map[string]int{},
		AnalysisCompleted: true,
	})
	var rendered strings.Builder
	for _, row := range rows {
		fmt.Fprintf(&rendered, "%s=%s\n", row.Key, row.Val)
	}
	text := rendered.String()
	if !strings.Contains(text, "3 whole files skipped") || !strings.Contains(text, "file processing: hash_read_error") {
		t.Fatalf("file processing metrics remain ambiguous: %s", text)
	}
}

func TestFileScanMetricRowsShowDirectoryAccessFailures(t *testing.T) {
	rows := fileScanMetricRows(&core.FileScanMetrics{
		DirectorySkipReasons: map[string]int{"read_error": 2, "disappeared": 1},
		DirectoryReadErrors:  map[string]int{"permission_denied": 2},
	})
	for _, row := range rows {
		if row.Key == "directory read error: permission_denied" && row.Val == "2" {
			return
		}
	}
	t.Fatal("HTML collector metrics omitted permission-denied directory count")
}

func TestBuildDataIncludesCanonicalIdentityDetails(t *testing.T) {
	pid := int32(4242)
	start := time.Date(2023, 11, 14, 22, 13, 20, 123000000, time.UTC)
	observed := start.Add(time.Minute)
	f := mk("process_scanner", core.RiskInfo, "Identity finding", "")
	f.ProcessID = &pid
	f.ProcessStartTime = &start
	f.ProcessName = "agent.exe"
	f.ExecutablePath = `C:\Program Files\Agent\agent.exe`
	f.ObservedAt = &observed
	f.RawObservationID = "process:000001"
	f.ProcessMetadataUnavailable = []string{"executable_path"}
	f.Details = map[string]any{"process": "agent.exe", "pid": int32(4242), "exe_path": f.ExecutablePath}
	r := sampleReport()
	r.Findings = []core.Finding{f}

	d := buildData(r)
	rows := map[string]string{}
	for _, row := range d.Groups[0].Findings[0].DetailRows {
		rows[row.Key] = row.Val
	}
	for key, want := range map[string]string{
		"detected_at": f.DetectedAt.UTC().Format(time.RFC3339Nano),
		"process_id":  "4242", "process_start_time": "2023-11-14T22:13:20.123Z",
		"process_name": "agent.exe", "executable_path": `C:\Program Files\Agent\agent.exe`,
		"observed_at": "2023-11-14T22:14:20.123Z", "raw_observation_id": "process:000001",
		"process_metadata_unavailable": "executable_path",
	} {
		if rows[key] != want {
			t.Errorf("detail row %q = %q, want %q; all rows=%v", key, rows[key], want, rows)
		}
	}
	for _, legacy := range []string{"process", "pid", "exe_path"} {
		if _, present := rows[legacy]; present {
			t.Errorf("HTML duplicated legacy identity alias %q: %v", legacy, rows)
		}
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

func TestIncompleteNoIndicatorsSeparatesAssessmentFromScanCoverage(t *testing.T) {
	r := New("test", "windows", "TESTBOX")
	r.Verdict = core.VerdictNoIndicators
	r.Complete = false
	r.ExecutionStatus = "finished"
	r.Coverage = 97.5
	r.Collectors = []core.Result{{
		Scanner: "file_scanner", Status: core.StatusPartial, Required: true,
		AssessmentCoverageSufficient: true,
		Metrics: &core.CollectorMetrics{FileScan: &core.FileScanMetrics{
			FilesDiscovered: 100, FilesConsidered: 20, FilesHashed: 20,
			YARABuildAvailable: true, YARAEnabled: true, YARARulesLoaded: 9,
			FileSkipReasons: map[string]int{"unsupported_type": 80}, DirectorySkipReasons: map[string]int{},
		}},
	}}
	p := filepath.Join(t.TempDir(), "incomplete-no-indicators.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	for _, marker := range []string{"Assessment", "No indicators", "Scan run finished; visibility gaps remain", "Collector completion", "not live scan progress", "97.5%", "YARA enabled", "9 compiled rules", "100", "20"} {
		if !strings.Contains(html, marker) {
			t.Errorf("HTML missing %q", marker)
		}
	}
	if strings.Contains(html, "completed scan found") {
		t.Fatal("incomplete no-indicators report claimed a completed scan")
	}
}

func TestStoppedExecutionIsNotPresentedAsFinished(t *testing.T) {
	r := New("test", "windows", "TESTBOX")
	r.ExecutionStatus = "stopped"
	r.StopReason = "timeout"
	r.Coverage = 64
	p := filepath.Join(t.TempDir(), "stopped.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "Scan stopped early (scan timeout)") || strings.Contains(text, "Scan run finished") {
		t.Fatal("stopped execution status is misleading")
	}
}

func TestCompleteEmptyReportUsesBoundedNoIndicatorsWording(t *testing.T) {
	r := New("test", "linux", "TESTBOX")
	r.Verdict = core.VerdictNoIndicators
	r.Complete = true
	p := filepath.Join(t.TempDir(), "complete.html")
	if err := r.WriteHTML(p); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	html := string(raw)
	for _, marker := range []string{
		"No threat indicators detected",
		"completed scan found no evidence strong enough to indicate compromise",
		"not a guarantee that the endpoint is clean",
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("completed no-indicators report missing %q", marker)
		}
	}
	if strings.Contains(html, "All clear") {
		t.Error("completed no-indicators report claimed all clear")
	}
}
