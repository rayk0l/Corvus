package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	contents "github.com/rayk0l/corvus/internal/sigpack"
)

func TestPrintFindingIncludesEvidenceClass(t *testing.T) {
	f := core.NewFinding("process_scanner", core.RiskHigh, "Encoded PowerShell", "test")
	f.EvidenceClass = core.EvidenceMaliciousBehavior
	f.Confidence = 80
	var out bytes.Buffer
	printFindingTo(&out, f)
	if !strings.Contains(out.String(), "[Malicious behavior]") {
		t.Fatalf("output omitted evidence class: %q", out.String())
	}
}

func TestPrintFindingIncludesConfidenceWithoutMITRE(t *testing.T) {
	f := core.NewFinding("network_scanner", core.RiskCritical, "Threat-intelligence peer match", "test")
	f.EvidenceClass = core.EvidenceAnomaly
	f.Confidence = 95

	var out bytes.Buffer
	printFindingTo(&out, f)
	if !strings.Contains(out.String(), "Confidence: 95") {
		t.Fatalf("output omitted confidence when MITRE mapping was empty: %q", out.String())
	}
}

func TestUnknownModuleFailsBeforeScanning(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--modules", "definitely_typo"}, &out, &errOut); code != 1 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "unknown module") {
		t.Fatalf("missing diagnostic: %q", errOut.String())
	}
}

func TestFullProfileIncludesEveryRegisteredCollector(t *testing.T) {
	selected := core.ProfileFull.ModuleSet()
	registry := buildRegistry()
	if len(selected) != len(registry) {
		t.Fatalf("full profile selected %d of %d collectors", len(selected), len(registry))
	}
	for _, scanner := range registry {
		if !selected[scanner.Name()] {
			t.Fatalf("full profile skipped %s", scanner.Name())
		}
	}
	if registry[0].Name() != "process_scanner" || registry[len(registry)-1].Name() != "file_scanner" {
		t.Fatal("volatile evidence must precede full file analysis")
	}
}

func TestFullScanPreflightRequiresWindowsReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, goos, privilege                string
		diagnostic, requireSigned, packReady bool
		wantError                            string
	}{
		{"standard Windows", "windows", "standard", false, true, true, "Administrator"},
		{"signed pack unavailable", "windows", "elevated", false, true, false, "signed content pack"},
		{"ready Windows", "windows", "elevated", false, true, true, ""},
		{"diagnostic subset", "windows", "standard", true, true, false, ""},
		{"development build", "windows", "elevated", false, false, false, ""},
		{"other platform", "linux", "standard", false, true, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := fullScanPreflight(tc.goos, tc.diagnostic, tc.privilege, tc.requireSigned, tc.packReady)
			if tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("preflight error=%v, want %q", err, tc.wantError)
			}
		})
	}
}

func TestQuickScanIsRejected(t *testing.T) {
	for _, args := range [][]string{{"-quick"}, {"-profile", "quick"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "quick") {
			t.Fatalf("args=%v code=%d error=%q", args, code, errOut.String())
		}
	}
}

func TestListModulesExcludesDeferredVulnerabilityScanner(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--list-modules"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), "vulnerability_scanner") ||
		!strings.Contains(out.String(), "file_scanner") {
		t.Fatalf("unexpected output: %q", out.String())
	}
}

func TestVerifySigpackEnforcesMinimumScannerVersion(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := contents.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	previousVersion, previousKey, previousRequired := version, sigpackPublicKey, requireSignedSigpack
	t.Cleanup(func() {
		version, sigpackPublicKey, requireSignedSigpack = previousVersion, previousKey, previousRequired
	})
	version = "3.3.0"
	sigpackPublicKey = base64.StdEncoding.EncodeToString(pub)
	requireSignedSigpack = "true"
	_, raw, err := contents.BuildManifest(dir, "fixture", "3.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := contents.WriteManifest(dir, raw); err != nil {
		t.Fatal(err)
	}
	if err := contents.SignManifest(dir, priv); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-verify-sigpack", "-sigpack", dir}, &out, &errOut); code != 0 {
		t.Fatalf("valid pack rejected: code=%d err=%s", code, errOut.String())
	}
	version = "3.2.9"
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-verify-sigpack", "-sigpack", dir}, &out, &errOut); code != 2 {
		t.Fatalf("old scanner accepted pack: code=%d output=%s", code, out.String())
	}
}

func TestScanIDsAreUnique(t *testing.T) {
	a, b := newScanID(), newScanID()
	if len(a) != 32 || len(b) != 32 || a == b {
		t.Fatalf("bad ids: %q %q", a, b)
	}
}

func TestModuleRequiredNeedsSelectionAndPlatformSupport(t *testing.T) {
	selected := map[string]bool{"dns_scanner": true}
	if moduleRequired(selected, "dns_scanner", "linux") {
		t.Fatal("unsupported selected module reported as required")
	}
	if !moduleRequired(selected, "dns_scanner", "windows") {
		t.Fatal("supported selected module not reported as required")
	}
	if moduleRequired(selected, "hosts_scanner", "linux") {
		t.Fatal("unselected module reported as required")
	}
}

func TestPendingResultMarksSelectedUnsupportedCollector(t *testing.T) {
	selected := map[string]bool{"dns_scanner": true}
	got := pendingResult(selected, "dns_scanner", "linux")
	if got.Scanner != "dns_scanner" || got.Status != "unsupported" || got.Required || got.Error != "" {
		t.Fatalf("unexpected pending result: %+v", got)
	}
}

func TestScanExitCodePrioritizesCancellation(t *testing.T) {
	tests := []struct {
		name      string
		cancelled bool
		complete  bool
		want      int
	}{
		{name: "cancelled incomplete scan", cancelled: true, complete: false, want: 130},
		{name: "incomplete scan", cancelled: false, complete: false, want: 2},
		{name: "complete scan", cancelled: false, complete: true, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := scanExitCode(tt.cancelled, tt.complete); got != tt.want {
				t.Fatalf("scanExitCode(%t, %t)=%d, want %d", tt.cancelled, tt.complete, got, tt.want)
			}
		})
	}
}

func TestDefaultOutputDir(t *testing.T) {
	base := t.TempDir()
	want := filepath.Join(base, "Corvus", "reports")
	if got, err := defaultOutputDir("windows", base); err != nil || got != want {
		t.Fatalf("Windows default = %q, %v; want %q", got, err, want)
	}
	if got, err := defaultOutputDir("windows", ""); err == nil || got != "" {
		t.Fatalf("missing LOCALAPPDATA accepted: %q, %v", got, err)
	}
	if got, err := defaultOutputDir("linux", ""); err != nil || got != "." {
		t.Fatalf("non-Windows default = %q, %v", got, err)
	}
}

func TestWindowsScanWithoutOutputFlagWritesToLocalAppData(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows default report location")
	}
	localAppData := t.TempDir()
	t.Setenv("LOCALAPPDATA", localAppData)
	pack := filepath.Join(t.TempDir(), "sigpack")
	if err := os.MkdirAll(filepath.Join(pack, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{
		"-modules", "attack_vector_scanner", "-timeout", "1ns", "-sigpack", pack,
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit=%d, want incomplete exit 2; stderr=%q", code, errOut.String())
	}
	paths, err := filepath.Glob(filepath.Join(localAppData, "Corvus", "reports", "corvus_report_*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("default report paths=%v err=%v", paths, err)
	}
}

func TestTimeoutIsIncompleteNotUserCancellation(t *testing.T) {
	root := t.TempDir()
	pack := filepath.Join(root, "sigpack")
	outDir := filepath.Join(root, "reports")
	if err := os.MkdirAll(filepath.Join(pack, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{
		"--modules", "attack_vector_scanner",
		"--timeout", "1ns",
		"--sigpack", pack,
		"-o", outDir,
	}, &out, &errOut)
	if code != 2 {
		t.Fatalf("exit=%d, want incomplete exit 2; stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Assessment:") || strings.Contains(out.String(), "Verdict:") {
		t.Fatalf("final output did not use assessment terminology: %q", out.String())
	}
	paths, err := filepath.Glob(filepath.Join(outDir, "corvus_report_*.json"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("report paths=%v err=%v", paths, err)
	}
	var got struct {
		TimedOut        bool   `json:"timed_out"`
		Cancelled       bool   `json:"cancelled"`
		Complete        bool   `json:"complete"`
		ExecutionStatus string `json:"execution_status"`
		StopReason      string `json:"stop_reason"`
		Verdict         string `json:"verdict"`
		Collectors      []struct {
			Scanner  string `json:"scanner"`
			Status   string `json:"status"`
			Required bool   `json:"required"`
		} `json:"collectors"`
	}
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.TimedOut || got.Cancelled || got.Complete || got.ExecutionStatus != "stopped" || got.StopReason != "timeout" || got.Verdict != string(core.VerdictLimitedVisibility) {
		t.Fatalf("timeout flags=%+v", got)
	}
	for _, collector := range got.Collectors {
		if collector.Scanner == "attack_vector_scanner" {
			if collector.Status != "failed" || !collector.Required {
				t.Fatalf("attack vector result=%+v", collector)
			}
			return
		}
	}
	t.Fatal("attack vector result missing from report")
}
