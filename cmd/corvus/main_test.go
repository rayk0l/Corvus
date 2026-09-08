package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPrintFindingIncludesEvidenceClass(t *testing.T) {
	f := core.NewFinding("process_scanner", core.RiskHigh, "Encoded PowerShell", "test")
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

func TestListModulesMarksVulnerabilityDisabled(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--list-modules"}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "vulnerability_scanner") ||
		!strings.Contains(out.String(), "temporarily disabled") {
		t.Fatalf("unexpected output: %q", out.String())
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
		TimedOut   bool `json:"timed_out"`
		Cancelled  bool `json:"cancelled"`
		Complete   bool `json:"complete"`
		Collectors []struct {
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
	if !got.TimedOut || got.Cancelled || got.Complete {
		t.Fatalf("timeout flags=%+v", got)
	}
	for _, collector := range got.Collectors {
		if collector.Scanner == "attack_vector_scanner" {
			if collector.Status != "success" || !collector.Required {
				t.Fatalf("attack vector result=%+v", collector)
			}
			return
		}
	}
	t.Fatal("attack vector result missing from report")
}
