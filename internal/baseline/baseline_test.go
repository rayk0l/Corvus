package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
	"github.com/rayk0l/corvus/internal/sigpack"
)

const testCommit = "1a037e6fe19e60d81816bffafbbf788589b3d4eb"

func TestBuildAggregatesMetricsAndSanitizesHostEvidence(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}

	start := time.Date(2026, 9, 9, 10, 0, 0, 0, time.UTC)
	observed := start.Add(time.Minute)
	pid10, pid11, pid12 := int32(10), int32(11), int32(12)
	findings := []core.Finding{
		baselineFinding("process_scanner", "process.powershell_no_profile", core.EvidenceContext, &pid10, &start, &observed, "process:000001", "powershell.exe", "PowerShell no-profile flag"),
		baselineFinding("process_scanner", "process.powershell_no_profile", core.EvidenceContext, &pid11, &start, &observed, "process:000002", "POWERSHELL.EXE", "PowerShell no-profile flag"),
		baselineFinding("process_scanner", "process.powershell_network_method", core.EvidenceContext, &pid10, &start, &observed, "process:000001", "powershell.exe", "Network retrieval method reference"),
		baselineFinding("network_scanner", "network.threat_intel_peer", core.EvidenceAnomaly, &pid12, nil, &observed, "network:000001", "", ""),
		baselineFinding("prefetch_scanner", "prefetch_scanner.finding", core.EvidenceForensicTrace, nil, nil, nil, "", "", ""),
	}
	findings[0].ExecutablePath = `C:\Users\secret\powershell.exe`
	findings[0].Details["cmdline"] = `powershell -File C:\Users\secret\script.ps1`
	findings[3].Details["remote_ip"] = "203.0.113.77"
	findings[3].ProcessMetadataUnavailable = []string{"process_start_time"}
	// findings[4] is a schema 3.1 FORENSIC_TRACE finding without a source
	// locator; 3.1 predates the locator rule and must still be accepted.

	rep := report.Report{
		SchemaVersion: "3.1", Scanner: "corvus", Version: "3.1-baseline.1", BuildCommit: testCommit,
		GOOS: "windows", GOARCH: "amd64", Hostname: "SECRET-HOST",
		Profile: "standard", Privilege: "elevated", Coverage: 97.5, Complete: false, Verdict: core.VerdictInconclusive,
		ContentPack: sigpack.Info{Path: `C:\Sensitive\sigpack`, Version: "SECRET-HOST", FilesVerified: 2, IntegrityValid: true, SignatureValid: true, SignatureRequired: true},
		Findings:    findings,
	}
	rep.Collectors = baselineCollectorResults(findings)
	for i := range rep.Collectors {
		if rep.Collectors[i].Scanner == "network_scanner" {
			rep.Collectors[i].Status = core.StatusPartial
			rep.Collectors[i].Error = `access denied C:\Users\secret`
			rep.Collectors[i].Warnings = []string{"SECRET-HOST"}
		}
	}
	runs := make([]RunInput, 0, 3)
	for i := 1; i <= 3; i++ {
		copy := rep
		copy.ScanID = fmt.Sprintf("stable-secret-id-%d", i)
		runs = append(runs, RunInput{
			ReportPath: writeBaselineReport(t, dir, fmt.Sprintf("input-%d.json", i), copy),
			OSVersion:  "10.0.26100", OSBuild: "26100.4946", OSArchitecture: "amd64",
			HostToken: fmt.Sprintf("%064x", i),
		})
	}

	got, err := Build(Manifest{
		FormatVersion: "1", BaselineCommit: testCommit, BinaryPath: binaryPath,
		Runs: runs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.BinarySHA256 != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("binary SHA-256 = %q", got.BinarySHA256)
	}
	if got.CohortSize != 3 || got.Platforms[0].Runs != 3 || got.Platforms[0].OSVersion != "10.0.26100" || got.Platforms[0].OSBuild != "26100.4946" || got.Platforms[0].OSArchitecture != "amd64" || got.Platforms[0].BinaryArchitecture != "amd64" {
		t.Fatalf("platform aggregation = %+v", got.Platforms)
	}
	if got.Coverage.CompleteRuns != 0 || got.Coverage.IncompleteRuns != 3 || got.Coverage.Percent.Mean != 97.5 {
		t.Errorf("coverage = %+v", got.Coverage)
	}
	if got.CollectorCoverage["network_scanner"].Partial != 3 || got.CollectorCoverage["network_scanner"].Errors != 3 || got.CollectorCoverage["network_scanner"].Warnings != 3 {
		t.Errorf("Network coverage = %+v", got.CollectorCoverage["network_scanner"])
	}
	if got.Findings.Total != 15 || got.Findings.ByModule["process_scanner"] != 9 || got.Findings.ByEvidenceClass[string(core.EvidenceContext)] != 9 {
		t.Errorf("finding counts = %+v", got.Findings)
	}
	if got.Findings.ByAssessmentEffect["eligible_to_affect"] != 3 || got.Findings.ByAssessmentEffect["supporting_only"] != 12 {
		t.Errorf("assessment-effect counts = %v", got.Findings.ByAssessmentEffect)
	}
	if got.Identity.ProcessScopedFindings != 12 || got.Identity.CompleteProcessInstances != 9 || got.Identity.MetadataUnavailable["process_start_time"] != 3 {
		t.Errorf("identity completeness = %+v", got.Identity)
	}
	if got.ObservedTime.WithObservedAt != 12 || got.ObservedTime.WithoutObservedAt != 3 {
		t.Errorf("observed-time completeness = %+v", got.ObservedTime)
	}
	if got.ProcessMultiplicity.CurrentPostDedupFindings != 9 || got.ProcessMultiplicity.DistinctRawObservations != 6 || got.ProcessMultiplicity.RawObservationsWithMultipleFindings != 3 || got.ProcessMultiplicity.DistinctProcessInstances != 6 {
		t.Errorf("process multiplicity = %+v", got.ProcessMultiplicity)
	}
	if got.LegacyV0Projection.Status != "complete" || got.LegacyV0Projection.ProjectableFindings != 9 || got.LegacyV0Projection.ProjectedPostDedupFindings != 6 || got.LegacyV0Projection.RemovedByProjection != 3 {
		t.Errorf("legacy projection = %+v", got.LegacyV0Projection)
	}

	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET-HOST", "stable-secret-id", runs[0].HostToken, "203.0.113.77", "powershell -File", `C:\\Users`, `C:\\Sensitive`} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("sanitized aggregate leaked %q: %s", secret, raw)
		}
	}
	if strings.Contains(string(raw), "0001-01-01") {
		t.Errorf("aggregate fabricated an unavailable content timestamp: %s", raw)
	}
}

func TestBuildMarksLegacyProjectionPartialWithoutEstimatingMissingKeys(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := baselineFinding("process_scanner", "process.powershell_no_profile", core.EvidenceContext, nil, nil, nil, "process:000001", "powershell.exe", "")
	manifest := validBaselineManifest(t, dir, binaryPath, validBaselineReport([]core.Finding{finding}))
	got, err := Build(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if got.LegacyV0Projection.Status != "partial" || got.LegacyV0Projection.UnprojectableFindings != 3 || got.LegacyV0Projection.ProjectedPostDedupFindings != 0 {
		t.Fatalf("unsafe legacy estimate was produced: %+v", got.LegacyV0Projection)
	}
}

func TestBuildLegacyProjectionUsesExactPatternText(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings := []core.Finding{
		baselineFinding("process_scanner", "process.powershell_no_profile", core.EvidenceContext, nil, nil, nil, "process:000001", "powershell.exe", "flag"),
		baselineFinding("process_scanner", "process.powershell_network_method", core.EvidenceContext, nil, nil, nil, "process:000002", "powershell.exe", " flag "),
		baselineFinding("process_scanner", "process.powershell_frombase64string", core.EvidenceContext, nil, nil, nil, "process:000003", "powershell.exe", "   "),
	}
	got, err := Build(validBaselineManifest(t, dir, binaryPath, validBaselineReport(findings)))
	if err != nil {
		t.Fatal(err)
	}
	if got.LegacyV0Projection.ProjectedPostDedupFindings != 9 || got.LegacyV0Projection.RemovedByProjection != 0 {
		t.Fatalf("legacy projection normalized exact pattern text: %+v", got.LegacyV0Projection)
	}
}

func TestBuildRejectsIncomparableOrUnsafeInputs(t *testing.T) {
	tests := []struct {
		name string
		edit func(*report.Report, *RunInput)
		want string
	}{
		{name: "pre-identity schema", edit: func(r *report.Report, _ *RunInput) { r.SchemaVersion = "3.0" }, want: "schema 3.1"},
		{name: "different commit", edit: func(r *report.Report, _ *RunInput) { r.BuildCommit = strings.Repeat("b", 40) }, want: "build commit"},
		{name: "different scanner version", edit: func(r *report.Report, _ *RunInput) { r.Version = "SECRET-HOST" }, want: "scanner version"},
		{name: "sensitive evidence enabled", edit: func(r *report.Report, _ *RunInput) { r.SensitiveEvidence = true }, want: "sensitive evidence"},
		{name: "non-Windows report", edit: func(r *report.Report, _ *RunInput) { r.GOOS = "linux" }, want: "Windows"},
		{name: "wrong report producer", edit: func(r *report.Report, _ *RunInput) { r.Scanner = "SECRET-HOST" }, want: "report producer"},
		{name: "non-standard profile", edit: func(r *report.Report, _ *RunInput) { r.Profile = "quick" }, want: "standard profile"},
		{name: "unsafe OS version", edit: func(_ *report.Report, run *RunInput) { run.OSVersion = "10.0 SECRET-HOST" }, want: "OS version"},
		{name: "IP as OS version", edit: func(_ *report.Report, run *RunInput) { run.OSVersion = "203.0.113.77" }, want: "OS version"},
		{name: "inconsistent OS build", edit: func(_ *report.Report, run *RunInput) { run.OSBuild = "19045.4780" }, want: "OS build"},
		{name: "missing OS architecture", edit: func(_ *report.Report, run *RunInput) { run.OSArchitecture = "" }, want: "OS architecture"},
		{name: "host text as OS architecture", edit: func(_ *report.Report, run *RunInput) { run.OSArchitecture = "SECRET-HOST" }, want: "OS architecture"},
		{name: "host text as metadata key", edit: func(r *report.Report, _ *RunInput) {
			f := baselineFinding("network_scanner", "network.tor_exit_peer", core.EvidenceContext, nil, nil, nil, "", "", "")
			f.ProcessMetadataUnavailable = []string{"SECRET-HOST"}
			r.Findings = []core.Finding{f}
		}, want: "metadata-unavailable"},
		{name: "host text as finding kind", edit: func(r *report.Report, _ *RunInput) {
			r.Findings = []core.Finding{baselineFinding("process_scanner", "process.SECRET-HOST", core.EvidenceContext, nil, nil, nil, "", "", "flag")}
		}, want: "allowlist"},
		{name: "kind belongs to another module", edit: func(r *report.Report, _ *RunInput) {
			r.Findings = []core.Finding{baselineFinding("process_scanner", "network.threat_intel_peer", core.EvidenceContext, nil, nil, nil, "", "", "flag")}
		}, want: "allowlist"},
		{name: "missing host token", edit: func(_ *report.Report, run *RunInput) { run.HostToken = "" }, want: "host_token"},
		{name: "malformed host token", edit: func(_ *report.Report, run *RunInput) { run.HostToken = "host-one" }, want: "host_token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			binaryPath := filepath.Join(dir, "corvus.exe")
			if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := validBaselineReport(nil)
			run := RunInput{OSVersion: "10.0.26100", OSBuild: "26100.4946", OSArchitecture: "amd64", HostToken: strings.Repeat("d", 64)}
			tt.edit(&r, &run)
			r.Collectors = baselineCollectorResults(r.Findings)
			manifest := validBaselineManifest(t, dir, binaryPath, validBaselineReport(nil))
			r.ScanID = "edited-run"
			run.ReportPath = writeBaselineReport(t, dir, "edited.json", r)
			manifest.Runs[0] = run
			_, err := Build(manifest)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Build() error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestBuildRejectsDuplicateRunsAndWrongPinnedCommit(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := validBaselineManifest(t, dir, binaryPath, validBaselineReport(nil))

	duplicate := manifest
	duplicate.Runs = append([]RunInput(nil), manifest.Runs...)
	duplicate.Runs[1].ReportPath = duplicate.Runs[0].ReportPath
	if _, err := Build(duplicate); err == nil || !strings.Contains(err.Error(), "duplicate report") {
		t.Fatalf("duplicate report error = %v", err)
	}

	duplicateHost := manifest
	duplicateHost.Runs = append([]RunInput(nil), manifest.Runs...)
	duplicateHost.Runs[1].HostToken = duplicateHost.Runs[0].HostToken
	if _, err := Build(duplicateHost); err == nil || !strings.Contains(err.Error(), "duplicate host_token") {
		t.Fatalf("duplicate host token error = %v", err)
	}

	tooSmall := manifest
	tooSmall.Runs = append([]RunInput(nil), manifest.Runs[:2]...)
	if _, err := Build(tooSmall); err == nil || !strings.Contains(err.Error(), "at least 3") {
		t.Fatalf("undersized cohort error = %v", err)
	}

	manifest.BaselineCommit = strings.Repeat("b", 40)
	if _, err := Build(manifest); err == nil || !strings.Contains(err.Error(), testCommit) {
		t.Fatalf("wrong pinned commit error = %v", err)
	}
}

func TestBuildRejectsIncompleteCoverageModelAndMixedContent(t *testing.T) {
	tests := []struct {
		name string
		edit func(*report.Report)
		want string
	}{
		{name: "missing collector rows", edit: func(r *report.Report) { r.Collectors = nil }, want: "collector set"},
		{name: "finding count mismatch", edit: func(r *report.Report) { r.Collectors[0].FindingCount++ }, want: "finding_count"},
		{name: "coverage mismatch", edit: func(r *report.Report) { r.Coverage = 99 }, want: "coverage"},
		{name: "completeness mismatch", edit: func(r *report.Report) { r.Complete = false }, want: "complete"},
		{name: "verdict mismatch", edit: func(r *report.Report) { r.Verdict = core.VerdictCompromised }, want: "verdict"},
		{name: "different content state", edit: func(r *report.Report) { r.ContentPack.Version = "pack-2" }, want: "content state"},
		{name: "negative verified files", edit: func(r *report.Report) { r.ContentPack.FilesVerified = -1 }, want: "files_verified"},
		{name: "finding on skipped collector", edit: func(r *report.Report) {
			f := baselineFinding("process_scanner", "process.powershell_no_profile", core.EvidenceContext, nil, nil, nil, "process:000001", "powershell.exe", "flag")
			r.Findings = []core.Finding{f}
			r.Collectors = baselineCollectorResults(r.Findings)
			for i := range r.Collectors {
				if r.Collectors[i].Scanner == "process_scanner" {
					r.Collectors[i].Status = core.StatusSkipped
				}
			}
		}, want: "cannot contain findings"},
		{name: "empty correlation row", edit: func(r *report.Report) {
			r.Collectors = append(r.Collectors, core.Result{Scanner: "correlation_engine", Status: core.StatusSuccess})
		}, want: "correlation_engine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			binaryPath := filepath.Join(dir, "corvus.exe")
			if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
				t.Fatal(err)
			}
			manifest := validBaselineManifest(t, dir, binaryPath, validBaselineReport(nil))
			changed := validBaselineReport(nil)
			changed.ScanID = "changed-run"
			tt.edit(&changed)
			manifest.Runs[0].ReportPath = writeBaselineReport(t, dir, "changed.json", changed)
			_, err := Build(manifest)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Build() error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestBuildRejectsTrailingReportData(t *testing.T) {
	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(binaryPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := validBaselineManifest(t, dir, binaryPath, validBaselineReport(nil))
	f, err := os.OpenFile(manifest.Runs[0].ReportPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n{}\n"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(manifest); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing report data error = %v", err)
	}
}

func baselineFinding(module, kind string, class core.EvidenceClass, pid *int32, start, observed *time.Time, rawID, processName, pattern string) core.Finding {
	f := core.NewFinding(module, core.RiskInfo, "synthetic title", "synthetic description")
	f.Kind = kind
	f.EvidenceClass = class
	f.ProcessID = pid
	f.ProcessStartTime = start
	f.ObservedAt = observed
	f.RawObservationID = rawID
	f.ProcessName = processName
	f.Details = map[string]any{}
	if pattern != "" {
		f.Details["pattern"] = pattern
	}
	return f
}

func validBaselineReport(findings []core.Finding) report.Report {
	r := report.Report{
		SchemaVersion: "3.1", Scanner: "corvus", Version: "3.1-baseline.1", BuildCommit: testCommit,
		GOOS: "windows", GOARCH: "amd64", Profile: "standard", Privilege: "elevated",
		Coverage: 100, Complete: true, Verdict: core.VerdictNoIndicators,
		ContentPack: sigpack.Info{Version: "pack-1", FilesVerified: 2, IntegrityValid: true},
		Findings:    findings,
	}
	r.Collectors = baselineCollectorResults(findings)
	return r
}

func baselineCollectorResults(findings []core.Finding) []core.Result {
	counts := map[string]int{}
	for _, finding := range findings {
		counts[finding.Module]++
	}
	modules := core.ProfileStandard.Modules()
	results := make([]core.Result, 0, len(modules)+2)
	for _, module := range modules {
		results = append(results, core.Result{Scanner: module, Status: core.StatusSuccess, Required: true, FindingCount: counts[module]})
	}
	results = append(results, core.Result{Scanner: "vulnerability_scanner", Status: core.StatusSkipped})
	if counts["correlation_engine"] > 0 {
		results = append(results, core.Result{Scanner: "correlation_engine", Status: core.StatusSuccess, FindingCount: counts["correlation_engine"]})
	}
	return results
}

func validBaselineManifest(t *testing.T, dir, binaryPath string, r report.Report) Manifest {
	t.Helper()
	runs := make([]RunInput, 0, 3)
	for i := 1; i <= 3; i++ {
		copy := r
		copy.ScanID = fmt.Sprintf("scan-%d", i)
		runs = append(runs, RunInput{
			ReportPath: writeBaselineReport(t, dir, fmt.Sprintf("input-%d.json", i), copy),
			OSVersion:  "10.0.26100", OSBuild: "26100.4946", OSArchitecture: "amd64",
			HostToken: fmt.Sprintf("%064x", i),
		})
	}
	return Manifest{FormatVersion: "1", BaselineCommit: testCommit, BinaryPath: binaryPath, Runs: runs}
}

func writeBaselineReport(t *testing.T, dir, name string, r report.Report) string {
	t.Helper()
	path := filepath.Join(dir, name)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
