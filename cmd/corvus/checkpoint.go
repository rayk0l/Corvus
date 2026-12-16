package main

import (
	"fmt"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
)

// scanCheckpoint preserves completed collectors while the next collector runs.
// A fatal runtime error cannot be recovered in-process, so an unfinished
// checkpoint must never look like a completed negative assessment.
type scanCheckpoint struct {
	base      *report.Report
	jsonPath  string
	htmlPath  string
	started   time.Time
	packReady bool
	selected  map[string]bool
	registry  []core.Scanner
}

func (c scanCheckpoint) save(results []core.Result, findings []core.Finding, scope core.ScanScope) error {
	snapshot := append([]core.Result(nil), results...)
	seen := make(map[string]bool, len(snapshot))
	for _, result := range snapshot {
		seen[result.Scanner] = true
	}
	for _, scanner := range c.registry {
		if seen[scanner.Name()] {
			continue
		}
		pending := pendingResult(c.selected, scanner.Name(), c.base.GOOS)
		if pending.Required {
			pending.Error = "collector had not completed when checkpoint was saved"
		}
		snapshot = append(snapshot, pending)
	}
	assessment := core.Assess(snapshot, c.packReady, true)
	rep := *c.base
	rep.Duration = time.Since(c.started).Seconds()
	rep.Verdict = assessment.Verdict
	rep.Coverage = assessment.Coverage
	rep.Complete = false
	rep.ExecutionStatus = "unfinished"
	rep.ScanScope = scope
	rep.Collectors = snapshot
	rep.Findings = append([]core.Finding(nil), findings...)
	core.SortFindings(rep.Findings)
	if err := rep.WriteJSON(c.jsonPath); err != nil {
		return fmt.Errorf("write JSON checkpoint: %w", err)
	}
	if err := rep.WriteHTML(c.htmlPath); err != nil {
		return fmt.Errorf("write HTML checkpoint: %w", err)
	}
	return nil
}
