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
		"NewProcessName": image, "CommandLine": command, "ParentProcessName": `C:\Windows\explorer.exe`,
	}}
}

func w3wpChild(record uint64, image, when string) evt {
	return evt{ID: 4688, RecordID: record, Time: when, Data: map[string]string{
		"NewProcessName": image, "ParentProcessName": `c:\windows\system32\inetsrv\W3WP.EXE`,
		"SubjectUserName": "DefaultAppPool", "CommandLine": "SECRET_VALUE",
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
	const xml = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4688</EventID><EventRecordID>2814</EventRecordID><TimeCreated SystemTime="2026-11-18T09:00:00Z"/></System><EventData><Data Name="NewProcessName">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data><Data Name="CommandLine">powershell.exe -EncodedCommand SECRET_VALUE</Data><Data Name="ParentProcessName">C:\Windows\explorer.exe</Data></EventData></Event>`
	events, err := parseWevtutilXML(xml)
	if err != nil || len(events) != 1 {
		t.Fatalf("parsed events=%d err=%v", len(events), err)
	}
	findings, err := processCreationFindings(context.Background(), events, processCreationEventLimit)
	if err != nil || len(findings) != 2 || findings[1].RawObservationID != "Security:4688:2814" || findings[1].ObservedAt == nil {
		t.Fatalf("XML findings=%+v err=%v", findings, err)
	}
}

func findingByKindAndChild(findings []core.Finding, child string) *core.Finding {
	for i := range findings {
		if findings[i].Kind == "eventlog.w3wp_child_process_created" && findings[i].Details["child_image"] == child {
			return &findings[i]
		}
	}
	return nil
}

func TestW3WPChildProcessClassification(t *testing.T) {
	tests := []struct {
		image string
		class core.EvidenceClass
		risk  core.RiskLevel
		conf  int
	}{
		{`C:\Windows\System32\whoami.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\certutil.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\mshta.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\curl.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\bitsadmin.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\net.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\nltest.exe`, core.EvidenceForensicTrace, core.RiskCritical, 85},
		{`C:\Windows\System32\cmd.exe`, core.EvidenceForensicTrace, core.RiskHigh, 75},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, core.EvidenceForensicTrace, core.RiskHigh, 75},
		{`C:\Program Files\PowerShell\7\pwsh.exe`, core.EvidenceForensicTrace, core.RiskHigh, 75},
		{`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe`, core.EvidenceAnomaly, core.RiskHigh, 70},
		{`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`, core.EvidenceContext, core.RiskInfo, 40},
		{`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe`, core.EvidenceContext, core.RiskInfo, 40},
		{`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe`, core.EvidenceContext, core.RiskInfo, 40},
	}
	for _, tt := range tests {
		child := strings.ToLower(tt.image[strings.LastIndex(tt.image, `\`)+1:])
		t.Run(child, func(t *testing.T) {
			findings, err := processCreationFindings(context.Background(),
				[]evt{w3wpChild(77, tt.image, "2026-12-09T01:02:03Z")}, processCreationEventLimit)
			if err != nil {
				t.Fatalf("err=%v", err)
			}
			f := findingByKindAndChild(findings, child)
			if f == nil {
				t.Fatalf("no w3wp finding for %s: %+v", child, findings)
			}
			if f.EvidenceClass != tt.class || f.Risk != tt.risk || f.Confidence != tt.conf {
				t.Fatalf("class/risk/conf = %s/%s/%d", f.EvidenceClass, f.Risk, f.Confidence)
			}
			if f.RawObservationID != "Security:4688:77" || f.ObservedAt == nil {
				t.Fatalf("locator=%q observed=%v", f.RawObservationID, f.ObservedAt)
			}
			if err := f.Validate(); err != nil {
				t.Fatalf("validate: %v", err)
			}
			ids, _ := f.Details["app_pool_identities"].([]string)
			if len(ids) != 1 || ids[0] != "DefaultAppPool" {
				t.Fatalf("app pool identities = %v", f.Details["app_pool_identities"])
			}
			text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
			if !strings.Contains(text, "process created") || strings.Contains(text, "executed successfully") {
				t.Fatalf("wording: %s", text)
			}
			if strings.Contains(fmt.Sprint(*f), "SECRET_VALUE") {
				t.Fatal("command line leaked")
			}
		})
	}
}

func TestW3WPChildAggregatesPerChildAndKeepsLocator(t *testing.T) {
	events := []evt{
		w3wpChild(10, `C:\Windows\System32\whoami.exe`, "2026-12-09T01:00:00Z"),
		w3wpChild(11, `C:\Windows\System32\whoami.exe`, "2026-12-09T03:00:00Z"),
		w3wpChild(12, `C:\Windows\System32\whoami.exe`, "2026-12-09T02:00:00Z"),
		// Same child, non-w3wp parent: not counted.
		processCreated(13, `C:\Windows\System32\whoami.exe`, "whoami"),
		// w3wp child outside the table: no finding.
		w3wpChild(14, `C:\Windows\System32\notepad.exe`, "2026-12-09T02:00:00Z"),
	}
	findings, err := processCreationFindings(context.Background(), events, processCreationEventLimit)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	var w3wp []core.Finding
	for _, f := range findings {
		if f.Kind == "eventlog.w3wp_child_process_created" {
			w3wp = append(w3wp, f)
		}
	}
	if len(w3wp) != 1 {
		t.Fatalf("w3wp findings = %+v", w3wp)
	}
	f := w3wp[0]
	if f.Details["event_count"] != 3 || f.Details["first_seen"] != "2026-12-09T01:00:00Z" || f.Details["last_seen"] != "2026-12-09T03:00:00Z" {
		t.Fatalf("details = %+v", f.Details)
	}
	if f.RawObservationID != "" {
		t.Fatalf("aggregated finding claimed single record %q", f.RawObservationID)
	}
	if err := f.Validate(); err != nil {
		t.Fatalf("aggregated forensic finding would be dropped: %v", err)
	}
	if v := core.Assess([]core.Result{{Status: core.StatusSuccess, Findings: findings}}, true, false).Verdict; v != core.VerdictSuspicious {
		t.Fatalf("verdict = %s, want SUSPICIOUS", v)
	}
}

func TestW3WPCompilerChildAloneDoesNotMoveVerdict(t *testing.T) {
	findings, err := processCreationFindings(context.Background(), []evt{
		w3wpChild(30, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`, "2026-12-09T01:00:00Z"),
		w3wpChild(31, `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe`, "2026-12-09T01:00:01Z"),
	}, processCreationEventLimit)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if v := core.Assess([]core.Result{{Status: core.StatusSuccess, Findings: findings}}, true, false).Verdict; v != core.VerdictNoIndicators {
		t.Fatalf("dynamic compilation alone produced verdict %s", v)
	}
}

func TestW3WPChildMissingParentIsPartialCoverage(t *testing.T) {
	noParent := evt{ID: 4688, RecordID: 40, Time: "2026-12-09T01:00:00Z", Data: map[string]string{
		"NewProcessName": `C:\Windows\System32\whoami.exe`,
	}}
	findings, err := processCreationFindings(context.Background(), []evt{noParent, noParent}, processCreationEventLimit)
	if !errors.Is(err, core.ErrPartialCoverage) || !strings.Contains(err.Error(), "ParentProcessName") {
		t.Fatalf("err=%v, want partial coverage naming ParentProcessName", err)
	}
	for _, f := range findings {
		if f.Kind == "eventlog.w3wp_child_process_created" {
			t.Fatalf("finding without parent evidence: %+v", f)
		}
	}
}
