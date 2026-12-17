//go:build windows

package eventlog

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/rayk0l/corvus/internal/core"
)

// Fixture mirrors real wevtutil /f:xml output shape.
const sampleXML = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4625</EventID><EventRecordID>42</EventRecordID>
    <TimeCreated SystemTime="2026-08-22T10:00:00.000Z"/></System>
  <EventData><Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">10.9.8.7</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>7045</EventID>
    <TimeCreated SystemTime="2026-08-22T11:00:00.000Z"/></System>
  <EventData><Data Name="ServiceName">EvilSvc</Data>
    <Data Name="ImagePath">C:\Users\bob\AppData\Local\Temp\svc.exe</Data></EventData>
</Event>`

func TestParseWevtutilXML(t *testing.T) {
	events, err := parseWevtutilXML(sampleXML)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 events, got %d", len(events))
	}
	if events[0].ID != 4625 || events[0].RecordID != 42 || dataOr(events[0], "TargetUserName") != "administrator" {
		t.Errorf("event0 parse wrong: %+v", events[0])
	}
	if events[0].Time != "2026-08-22T10:00:00.000Z" {
		t.Errorf("event time not parsed from TimeCreated attribute: %q", events[0].Time)
	}
	if ip := dataOr(events[0], "IpAddress"); ip != "10.9.8.7" {
		t.Errorf("IpAddress = %q", ip)
	}
	if path := dataOr(events[1], "ImagePath"); path == "" {
		t.Error("ImagePath missing")
	}
}

func TestParse4104PreservesFragmentWhitespace(t *testing.T) {
	const xml = `<Event><System><EventID>4104</EventID></System><EventData><Data Name="ScriptBlockText">Write-Output&#xA; </Data><Data Name="MessageNumber"> 1 </Data></EventData></Event>`
	events, err := parseWevtutilXML(xml)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	if got := events[0].Data["ScriptBlockText"]; got != "Write-Output\n " {
		t.Fatalf("script fragment changed at boundary: %q", got)
	}
	if got := events[0].Data["MessageNumber"]; got != "1" {
		t.Fatalf("metadata not trimmed: %q", got)
	}
}

func TestPowerShell4104ReassemblesLayeredSyntaxWithoutExecutionClaim(t *testing.T) {
	part := func(id string, number, total int, text, when string, record uint64) evt {
		return evt{ID: 4104, Time: when, RecordID: record, Data: map[string]string{
			"ScriptBlockId": id, "MessageNumber": fmt.Sprint(number), "MessageTotal": fmt.Sprint(total), "ScriptBlockText": text}}
	}
	events := []evt{
		part("layered", 2, 2, `$sb=[ScriptBlock]::Create($code); & $sb # SECRET_VALUE`, "2026-11-18T08:00:01Z", 102),
		part("layered", 1, 2, `$data=[Convert]::FromBase64String($text);$plain=Invoke-AesDecrypt $data;$gz=[IO.Compression.GZipStream]::new($plain)`, "2026-11-18T08:00:00Z", 101),
		part("benign", 1, 1, `$data=[Convert]::FromBase64String($text); Add-Type -TypeDefinition $code`, "2026-11-18T08:00:02Z", 103),
	}
	const channel = "Microsoft-Windows-PowerShell/Operational"
	findings, err := powerShellFindingsFromEvents(context.Background(), events, false, channel)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	var layered, contextFinding *core.Finding
	for i := range findings {
		switch findings[i].Kind {
		case "eventlog.powershell_layered_loader_syntax":
			layered = &findings[i]
		case "eventlog.powershell_review_tokens":
			contextFinding = &findings[i]
		}
	}
	if layered == nil || contextFinding == nil || layered.EvidenceClass != core.EvidenceAnomaly || contextFinding.EvidenceClass != core.EvidenceContext {
		t.Fatalf("classification=%+v", findings)
	}
	if layered.ObservedAt == nil || layered.ObservedAt.UTC().Format(time.RFC3339) != "2026-11-18T08:00:01Z" || layered.RawObservationID != channel+":4104:102" || layered.Details["source_channel"] != channel {
		t.Fatalf("event provenance=%+v", layered)
	}
	if core.Assess([]core.Result{{Findings: findings}}, true, false).Verdict != core.VerdictNoIndicators {
		t.Fatal("syntax alone changed threat verdict")
	}
	if strings.Contains(fmt.Sprint(findings), "SECRET_VALUE") {
		t.Fatal("raw script text leaked")
	}
}

func TestPowerShell4104IncompleteFragmentsRemainVisible(t *testing.T) {
	findings, err := powerShellFindingsFromEvents(context.Background(), []evt{{ID: 4104, Data: map[string]string{
		"ScriptBlockId": "incomplete", "MessageNumber": "1", "MessageTotal": "2", "ScriptBlockText": "FromBase64String"}}}, false, "PowerShellCore/Operational")
	if !errors.Is(err, core.ErrPartialCoverage) || len(findings) != 0 {
		t.Fatalf("incomplete group findings=%+v err=%v", findings, err)
	}
}

func TestPowerShell4104CancellationAndSourceCoverage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := powerShellFindingsFromEvents(ctx, []evt{{ID: 4104}}, false, "PowerShellCore/Operational"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled analysis error=%v", err)
	}
	if err := eventSourceCoverageError(context.Background(), nil, errors.New("Security access denied"), nil); !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("one source failed error=%v; want partial", err)
	}
	if err := eventSourceCoverageError(context.Background(), errors.New("Security access denied"), errors.New("System access denied"), errors.New("4104 access denied")); errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("all sources failed error=%v; want failed", err)
	}
	if err := eventSourceCoverageError(ctx, nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled source coverage error=%v", err)
	}
}

func TestPowerShellChannelGapDoesNotAssertPolicy(t *testing.T) {
	if gap := powerShellChannelGapFinding("enabled: true", "PowerShellCore/Operational"); gap != nil {
		t.Fatalf("enabled event channel flagged: %+v", gap)
	}
	gap := powerShellChannelGapFinding("enabled: false", "PowerShellCore/Operational")
	if gap == nil || gap.EvidenceClass != core.EvidenceContext || gap.Kind != "eventlog.visibility_gap" || gap.Details["source_channel"] != "PowerShellCore/Operational" {
		t.Fatalf("disabled event channel gap=%+v", gap)
	}
	text := strings.ToLower(gap.Title + " " + gap.Description)
	if strings.Contains(text, "script block logging is disabled") || !strings.Contains(text, "policy was not verified") {
		t.Fatalf("channel observation overstated policy: %q", text)
	}
}

func TestPowerShellChannelInventoryUsesExactChannelNames(t *testing.T) {
	list := "Microsoft-Windows-PowerShell/Operational\r\nPowerShellCore/Operational\r\n"
	if !eventChannelListed(list, "PowerShellCore/Operational") || eventChannelListed(list, "PowerShellCore") || eventChannelListed(list, "Other/Operational") {
		t.Fatal("optional channel discovery mismatch")
	}
}

func TestPowerShellCoreSourceIdentityDoesNotCollideWithWindowsPowerShell(t *testing.T) {
	events := []evt{{ID: 4104, Time: "2026-11-18T08:00:01Z", RecordID: 102, Data: map[string]string{
		"ScriptBlockId": "same", "MessageNumber": "1", "MessageTotal": "1",
		"ScriptBlockText": `$data=[Convert]::FromBase64String($text);$plain=Invoke-AesDecrypt $data;$gz=[IO.Compression.GZipStream]::new($plain);$sb=[ScriptBlock]::Create($code)`,
	}}}
	windows, err := powerShellFindingsFromEvents(context.Background(), events, false, "Microsoft-Windows-PowerShell/Operational")
	if err != nil || len(windows) != 1 {
		t.Fatalf("Windows PowerShell findings=%d err=%v", len(windows), err)
	}
	coreFindings, err := powerShellFindingsFromEvents(context.Background(), events, false, "PowerShellCore/Operational")
	if err != nil || len(coreFindings) != 1 || windows[0].RawObservationID == coreFindings[0].RawObservationID {
		t.Fatalf("channel source identity collision: windows=%v core=%v err=%v", windows, coreFindings, err)
	}
}

func TestDecodeUnicodeWevtutilEvents(t *testing.T) {
	content := strings.Replace(sampleXML, "EvilSvc", "ŞüpheliServis", 1)
	units := utf16.Encode([]rune(content))
	out := []byte{0xff, 0xfe}
	for _, unit := range units {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	decoded, err := decodeWevtutilOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	events, err := parseWevtutilXML(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || dataOr(events[1], "ServiceName") != "ŞüpheliServis" {
		t.Fatalf("Unicode event evidence not preserved: %+v", events)
	}
	if got := serviceInstallFinding(events[1]); got.EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("suspicious fixture class = %s", got.EvidenceClass)
	}
}

func TestDecodeWevtutilOutputRejectsMalformedBytes(t *testing.T) {
	for name, out := range map[string][]byte{
		"odd UTF-16 byte count": {0xff, 0xfe, 0x41},
		"unpaired surrogate":    {0xff, 0xfe, 0x00, 0xd8},
		"invalid UTF-8":         {0xff, 0x61},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeWevtutilOutput(out); err == nil {
				t.Fatal("malformed output must remain a coverage error")
			}
		})
	}
	if got, err := decodeWevtutilOutput([]byte(sampleXML)); err != nil || got != sampleXML {
		t.Fatalf("valid UTF-8 fallback changed: %v", err)
	}
}

func TestParseEmpty(t *testing.T) {
	if evts, _ := parseWevtutilXML(""); len(evts) != 0 {
		t.Error("empty input should yield no events")
	}
}

func TestSuspiciousServicePathDetection(t *testing.T) {
	lower := strings.ToLower(`C:\Users\bob\AppData\Local\Temp\svc.exe`)
	if !strings.Contains(lower, "\\appdata\\") && !strings.Contains(lower, "\\temp\\") {
		t.Fatal("fixture path should be flagged user-writable")
	}
}

func TestInterfaceCompliance(t *testing.T) {
	var s Scanner
	if s.Name() != moduleName || s.Heavy() {
		t.Error("scanner metadata wrong")
	}
}

func TestEventEvidenceClassification(t *testing.T) {
	tests := []struct {
		eventID int
		want    core.EvidenceClass
	}{
		{eventID: 4625, want: core.EvidenceAnomaly},
		{eventID: 4720, want: core.EvidenceContext},
		{eventID: 4732, want: core.EvidenceContext},
		{eventID: 7045, want: core.EvidenceContext},
		{eventID: 104, want: core.EvidenceAnomaly},
		{eventID: 1102, want: core.EvidenceAnomaly},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("event_%d", tt.eventID), func(t *testing.T) {
			f := mkF(core.RiskHigh, "test", "test", "", map[string]any{"event_id": tt.eventID})
			if f.EvidenceClass != tt.want {
				t.Fatalf("event %d evidence class = %s, want %s", tt.eventID, f.EvidenceClass, tt.want)
			}
		})
	}
}

func TestEventTimeIsObservedAt(t *testing.T) {
	f := serviceInstallFinding(evt{Time: "2026-08-22T11:00:00.000Z", Data: map[string]string{
		"ServiceName": "Example", "ImagePath": `C:\Program Files\Example\svc.exe`,
	}})
	if f.ObservedAt == nil || f.ObservedAt.UTC().Format("2006-01-02T15:04:05Z") != "2026-08-22T11:00:00Z" {
		t.Fatalf("event time not preserved: %+v", f.ObservedAt)
	}
}

func TestServiceInstallRedactsCommandArguments(t *testing.T) {
	f := serviceInstallFinding(evt{Data: map[string]string{
		"ServiceName": "SecretSvc", "ImagePath": `C:\Windows\System32\powershell.exe -token SECRET_VALUE`,
	}})
	if strings.Contains(fmt.Sprint(f.Details)+f.Description, "SECRET_VALUE") {
		t.Fatal("service event leaked command arguments")
	}
}

func TestServiceInstallationUsesPathProvenance(t *testing.T) {
	ordinary := serviceInstallFinding(evt{Time: "", Data: map[string]string{
		"ServiceName": "Claude",
		"ImagePath":   `"C:\Program Files\WindowsApps\Claude_1.0_x64__publisher\app\cowork-svc.exe"`,
	}})
	if ordinary.EvidenceClass != core.EvidenceContext || ordinary.Risk != core.RiskInfo {
		t.Fatalf("installed-app service=%s/%s, want CONTEXT/INFO", ordinary.EvidenceClass, ordinary.Risk)
	}
	if ordinary.Details["when"] != "" {
		t.Fatalf("missing event time must remain explicit: %+v", ordinary.Details)
	}

	suspicious := serviceInstallFinding(evt{Data: map[string]string{
		"ServiceName": "TempSvc",
		"ImagePath":   `C:\Users\Example\AppData\Local\Temp\svc.exe`,
	}})
	if suspicious.EvidenceClass != core.EvidenceAnomaly || suspicious.Risk != core.RiskHigh {
		t.Fatalf("user-writable service=%s/%s, want ANOMALY/HIGH", suspicious.EvidenceClass, suspicious.Risk)
	}
	if suspicious.EvidenceClass == core.EvidenceMaliciousBehavior {
		t.Fatal("Event 7045 alone must not claim malicious behavior")
	}

	malformed := serviceInstallFinding(evt{Data: map[string]string{
		"ServiceName": "MalformedSvc",
		"ImagePath":   `"C:\Program Files\Vendor\svc.exe`,
	}})
	if malformed.EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("malformed quoted path class=%s want ANOMALY", malformed.EvidenceClass)
	}
	unquoted := serviceInstallFinding(evt{Data: map[string]string{
		"ServiceName": "UnquotedSvc",
		"ImagePath":   `C:\Program Files\Vendor\svc.exe -service`,
	}})
	if unquoted.EvidenceClass != core.EvidenceAnomaly || unquoted.Risk != core.RiskHigh {
		t.Fatalf("unquoted protected path=%s/%s, want ANOMALY/HIGH", unquoted.EvidenceClass, unquoted.Risk)
	}
	for _, path := range []string{`%windir%\System32\driver.sys`, `\??\C:\Windows\System32\svchost.exe -k netsvcs`} {
		class, risk := classifyServiceImagePath(path)
		if class != core.EvidenceContext || risk != core.RiskInfo {
			t.Errorf("normalized protected path %q=%s/%s", path, class, risk)
		}
	}
}

func TestOrdinaryServiceEventsAreGroupedByServiceIdentity(t *testing.T) {
	events := []evt{
		{Data: map[string]string{"ServiceName": "Claude", "ImagePath": `"C:\Program Files\WindowsApps\Claude_1\svc.exe"`}},
		{Data: map[string]string{"ServiceName": "claude", "ImagePath": `"C:\Program Files\WindowsApps\Claude_2\svc.exe"`}},
	}
	findings := serviceInstallFindings(events)
	if len(findings) != 1 {
		t.Fatalf("got %d service findings, want one grouped finding", len(findings))
	}
	if findings[0].Details["event_count"] != 2 {
		t.Fatalf("grouped count=%v, want 2", findings[0].Details["event_count"])
	}
	paths, ok := findings[0].Details["image_paths"].([]string)
	if !ok || len(paths) != 2 {
		t.Fatalf("bounded image path sample=%#v", findings[0].Details["image_paths"])
	}
}

func TestGroupedServiceEventsRetainStrongestPathConcern(t *testing.T) {
	findings := serviceInstallFindings([]evt{
		{Data: map[string]string{"ServiceName": "MixedSvc", "ImagePath": `C:\Users\Example\AppData\Local\Temp\svc.exe`}},
		{Data: map[string]string{"ServiceName": "mixedsvc", "ImagePath": `C:\Vendor\svc.exe`}},
	})
	if len(findings) != 1 || findings[0].Risk != core.RiskHigh || findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("grouped service lost strongest concern: %+v", findings)
	}
}

func TestSecurityAndServiceEventsCarryRecordLocators(t *testing.T) {
	failed := make([]evt, 0, 12)
	for i := 0; i < 12; i++ {
		failed = append(failed, evt{ID: 4625, RecordID: uint64(900 - i), Time: "2026-12-01T10:00:00Z",
			Data: map[string]string{"TargetUserName": "svc"}})
	}
	logon := failedLogonFinding(failed)
	if logon == nil || logon.RawObservationID != "Security:4625:900" {
		t.Fatalf("4625 finding = %+v", logon)
	}
	if ids, _ := logon.Details["sample_record_ids"].([]uint64); len(ids) != 5 || ids[0] != 900 {
		t.Fatalf("sample_record_ids = %v", logon.Details["sample_record_ids"])
	}
	if failedLogonFinding(failed[:9]) != nil {
		t.Fatal("below-threshold 4625 events must not produce a finding")
	}

	account := newAccountFinding(evt{ID: 4720, RecordID: 77, Time: "2026-12-01T10:00:00Z"}, "newuser")
	if account.RawObservationID != "Security:4720:77" {
		t.Fatalf("4720 raw id = %q", account.RawObservationID)
	}
	if noID := newAccountFinding(evt{ID: 4720}, "newuser"); noID.RawObservationID != "" {
		t.Fatalf("missing record id must not invent a locator: %q", noID.RawObservationID)
	}

	grouped := serviceInstallFindings([]evt{
		{ID: 7045, RecordID: 10, Data: map[string]string{"ServiceName": "Svc", "ImagePath": `C:\Windows\System32\svc.exe`}},
		{ID: 7045, RecordID: 11, Data: map[string]string{"ServiceName": "Svc", "ImagePath": `C:\Users\Public\svc.exe`}},
	})
	if len(grouped) != 1 {
		t.Fatalf("grouped = %+v", grouped)
	}
	if grouped[0].RawObservationID != "System:7045:11" {
		t.Fatalf("grouped 7045 raw id should follow the strongest concern: %q", grouped[0].RawObservationID)
	}
	if ids, _ := grouped[0].Details["record_ids"].([]uint64); len(ids) != 2 {
		t.Fatalf("record_ids = %v", grouped[0].Details["record_ids"])
	}
}
