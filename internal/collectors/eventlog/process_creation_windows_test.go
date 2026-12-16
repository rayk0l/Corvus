//go:build windows

package eventlog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func processCreated(record uint64, image, command string) evt {
	return evt{ID: 4688, RecordID: record, Time: "2026-11-18T09:00:00Z", Data: map[string]string{
		"NewProcessName": image, "CommandLine": command,
	}}
}

func TestProcessCreationEvidenceIsBoundedAndRedacted(t *testing.T) {
	events := []evt{
		processCreated(4, `C:\Windows\System32\notepad.exe`, `notepad.exe secret=ONE`),
		processCreated(5, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe -NoProfile -File C:\Private\SECRET_VALUE.ps1`),
		processCreated(6, `C:\Program Files\PowerShell\7\pwsh.exe`, `pwsh.exe -EncodedCommand SECRET_VALUE`),
	}
	findings, err := processCreationFindings(context.Background(), events, processCreationEventLimit)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	for _, finding := range findings {
		if err := finding.Validate(); err != nil {
			t.Fatalf("finding would be skipped by CLI: %v", err)
		}
	}
	summary, syntax := findings[0], findings[1]
	if summary.Kind != "eventlog.powershell_process_created" || summary.EvidenceClass != core.EvidenceContext ||
		summary.Details["process_count"] != 2 || summary.Details["file_switch_references"] != 1 ||
		summary.Details["command_line_present"] != 2 {
		t.Fatalf("process summary=%+v", summary)
	}
	if syntax.Kind != "eventlog.powershell_encoded_command_syntax" || syntax.EvidenceClass != core.EvidenceAnomaly ||
		syntax.RawObservationID != "Security:4688:6" || syntax.ObservedAt == nil ||
		syntax.ObservedAt.UTC().Format(time.RFC3339) != "2026-11-18T09:00:00Z" {
		t.Fatalf("encoded syntax=%+v", syntax)
	}
	if strings.Contains(fmt.Sprint(findings), "SECRET_VALUE") || strings.Contains(fmt.Sprint(findings), "notepad.exe secret=ONE") {
		t.Fatal("raw command-line data leaked")
	}
	if core.Assess([]core.Result{{Findings: findings}}, true, false).Verdict != core.VerdictNoIndicators {
		t.Fatal("historical syntax alone changed threat verdict")
	}
}

func TestOrdinaryPowerShellProcessCreationIsContext(t *testing.T) {
	findings, err := processCreationFindings(context.Background(), []evt{
		processCreated(20, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe -NoProfile -File C:\Ops\maintenance.ps1`),
	}, processCreationEventLimit)
	if err != nil || len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext || findings[0].RawObservationID != "Security:4688:20" {
		t.Fatalf("ordinary process creation=%+v err=%v", findings, err)
	}
}

func TestProcessCreationCoverageGapsRemainVisible(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events []evt
		limit  int
	}{
		{"audit records absent", nil, processCreationEventLimit},
		{"command line absent", []evt{processCreated(1, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "")}, processCreationEventLimit},
		{"query cap", []evt{processCreated(1, `C:\Windows\notepad.exe`, "notepad.exe")}, 1},
		{"malformed event", []evt{processCreated(1, "", "")}, processCreationEventLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := processCreationFindings(context.Background(), tc.events, tc.limit)
			if !errors.Is(err, core.ErrPartialCoverage) {
				t.Fatalf("coverage error=%v, want partial", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := processCreationFindings(ctx, []evt{processCreated(1, `C:\Windows\powershell.exe`, "")}, processCreationEventLimit); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error=%v", err)
	}
}

func TestProcessCreationXMLUsesWindowsAuditFieldNames(t *testing.T) {
	const xml = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID><EventRecordID>2814</EventRecordID><TimeCreated SystemTime="2026-11-18T09:00:00Z"/></System><EventData><Data Name="NewProcessName">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name="CommandLine">powershell.exe -EncodedCommand SECRET_VALUE</Data></EventData></Event>`
	events, err := parseWevtutilXML(xml)
	if err != nil || len(events) != 1 {
		t.Fatalf("parsed events=%d err=%v", len(events), err)
	}
	findings, err := processCreationFindings(context.Background(), events, processCreationEventLimit)
	if err != nil || len(findings) != 2 || findings[1].RawObservationID != "Security:4688:2814" || findings[1].ObservedAt == nil {
		t.Fatalf("XML findings=%+v err=%v", findings, err)
	}
}
