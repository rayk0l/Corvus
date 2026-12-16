package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
)

func TestCheckpointPreservesCompletedCollectorsWithoutClaimingCompletion(t *testing.T) {
	dir := t.TempDir()
	base := report.New("test", "windows", "fixture-host")
	base.ScanID = "0123456789abcdef0123456789abcdef"
	checkpoint := scanCheckpoint{
		base: base, jsonPath: filepath.Join(dir, "scan.json"),
		htmlPath: filepath.Join(dir, "scan.html"), started: time.Now(),
		packReady: true, selected: core.ProfileFull.ModuleSet(), registry: buildRegistry(),
	}
	completed := core.Result{Scanner: "process_scanner", Required: true, Status: core.StatusSuccess}
	if err := checkpoint.save([]core.Result{completed}, nil, core.ScanScope{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(checkpoint.jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var got report.Report
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.ExecutionStatus != "unfinished" || got.Complete || got.Verdict != core.VerdictLimitedVisibility {
		t.Fatalf("checkpoint claimed a completed assessment: status=%s complete=%t verdict=%s", got.ExecutionStatus, got.Complete, got.Verdict)
	}
	if len(got.Collectors) != len(checkpoint.registry) {
		t.Fatalf("collector count=%d want %d", len(got.Collectors), len(checkpoint.registry))
	}
	if got.Collectors[0].Scanner != completed.Scanner || got.Collectors[0].Status != core.StatusSuccess {
		t.Fatalf("completed collector lost: %+v", got.Collectors[0])
	}
	last := got.Collectors[len(got.Collectors)-1]
	if last.Scanner != "file_scanner" || last.Status != core.StatusSkipped || !last.Required || last.Error == "" {
		t.Fatalf("pending file collector hidden: %+v", last)
	}
	html, err := os.ReadFile(checkpoint.htmlPath)
	if err != nil || !strings.Contains(string(html), "Last saved checkpoint; scan did not finish") {
		t.Fatalf("HTML did not mark unfinished checkpoint: err=%v", err)
	}
	if err := checkpoint.save([]core.Result{completed, {Scanner: "network_scanner", Required: true, Status: core.StatusSuccess}}, nil, core.ScanScope{}); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "scan.*"))
	if err != nil || len(files) != 2 {
		t.Fatalf("checkpoint files=%v err=%v", files, err)
	}
}
