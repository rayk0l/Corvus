//go:build windows

package eventlog

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

const processCreationEventLimit = 2000

var encodedCommandSwitch = regexp.MustCompile(`(?i)(?:^|[\s"'])-(?:encodedcommand|enc)(?:[\s:"']|$)`)
var fileSwitch = regexp.MustCompile(`(?i)(?:^|[\s"'])-file(?:[\s:"']|$)`)

func (s *Scanner) scanProcessCreationLog(ctx context.Context) ([]core.Finding, error) {
	events, err := queryEvents(ctx, "Security", []int{4688}, processCreationEventLimit)
	if err != nil {
		return nil, fmt.Errorf("Security 4688: %w", err)
	}
	return processCreationFindings(ctx, events, processCreationEventLimit)
}

// processCreationFindings reports historical process-creation observations.
// The command line is inspected in memory but never copied into a finding.
// A created PowerShell process does not prove that a script or command succeeded.
func processCreationFindings(ctx context.Context, events []evt, limit int) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, core.NewPartialCoverageError(false,
			"Security 4688 returned no process creation records in seven days; process-creation audit state is unverified")
	}
	var failures []error
	if len(events) >= limit {
		failures = append(failures, core.NewPartialCoverageError(false,
			"Security 4688 query reached %d events; older process creations may be outside scope", limit))
	}
	var total, withCommand, withoutCommand, fileReferences, encoded, malformed int
	var latest, encodedLatest time.Time
	var latestRecord, encodedRecord uint64
	images := map[string]bool{}
	var sampleRecords []uint64
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		image := strings.TrimSpace(dataOr(event, "NewProcessName"))
		if image == "" {
			malformed++
			continue
		}
		base := strings.ToLower(filepath.Base(image))
		if base != "powershell.exe" && base != "pwsh.exe" {
			continue
		}
		total++
		images[base] = true
		if event.RecordID != 0 && len(sampleRecords) < 3 {
			sampleRecords = append(sampleRecords, event.RecordID)
		}
		when, timeErr := time.Parse(time.RFC3339Nano, event.Time)
		if timeErr == nil && when.After(latest) {
			latest, latestRecord = when, event.RecordID
		}
		command := dataOr(event, "CommandLine")
		if command == "" {
			withoutCommand++
			continue
		}
		withCommand++
		if fileSwitch.MatchString(command) {
			fileReferences++
		}
		if encodedCommandSwitch.MatchString(command) {
			encoded++
			if timeErr == nil && when.After(encodedLatest) {
				encodedLatest, encodedRecord = when, event.RecordID
			}
		}
	}
	if malformed > 0 {
		failures = append(failures, core.NewPartialCoverageError(false,
			"Security 4688 records without NewProcessName: %d", malformed))
	}
	w3wpFindings, w3wpErr := w3wpChildFindings(events)
	if w3wpErr != nil {
		failures = append(failures, w3wpErr)
	}
	if withoutCommand > 0 {
		failures = append(failures, core.NewPartialCoverageError(false,
			"Security 4688 PowerShell command lines unavailable: %d of %d process creations", withoutCommand, total))
	}
	var findings []core.Finding
	if total > 0 {
		imageNames := make([]string, 0, len(images))
		for image := range images {
			imageNames = append(imageNames, image)
		}
		sort.Strings(imageNames)
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("PowerShell process creation recorded (%d event(s))", total),
			"Security 4688 records show PowerShell processes were created. Their command lines may be absent, and these records do not show whether a script or command succeeded.")
		f.Kind = "eventlog.powershell_process_created"
		f.EvidenceClass = core.EvidenceContext
		f.Confidence = 95
		f.Details = map[string]any{
			"event_id": 4688, "source_channel": "Security", "process_count": total,
			"command_line_present": withCommand, "command_line_unavailable": withoutCommand,
			"file_switch_references": fileReferences, "image_names": imageNames,
			"sample_record_ids": sampleRecords, "queried_events": len(events),
			"time_semantics": "most recent PowerShell process creation in queried records",
		}
		if !latest.IsZero() {
			f.ObservedAt = &latest
		}
		if total == 1 && latestRecord != 0 {
			f.RawObservationID = fmt.Sprintf("Security:4688:%d", latestRecord)
		}
		f.Remediation = "Compare the event time and process identity with script-block, file, and operator activity before drawing a conclusion."
		findings = append(findings, f)
	}
	if encoded > 0 {
		f := core.NewFinding(moduleName, core.RiskMedium,
			fmt.Sprintf("PowerShell 4688 command line references encoded-command switch (%d event(s))", encoded),
			"Security 4688 command-line text contains an encoded-command switch. Legitimate automation can use this syntax; the record does not establish what the encoded content did.")
		f.Kind = "eventlog.powershell_encoded_command_syntax"
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 80
		f.Details = map[string]any{"event_id": 4688, "source_channel": "Security", "event_count": encoded,
			"marker": "encoded-command switch text", "queried_events": len(events),
			"time_semantics": "most recent matched process creation in queried records"}
		if !encodedLatest.IsZero() {
			f.ObservedAt = &encodedLatest
		}
		if encoded == 1 && encodedRecord != 0 {
			f.RawObservationID = fmt.Sprintf("Security:4688:%d", encodedRecord)
		}
		f.Remediation = "Verify the command source and related 4104 or file evidence. Preserve the event before taking response action."
		findings = append(findings, f)
	}
	findings = append(findings, w3wpFindings...)
	return findings, errors.Join(failures...)
}

// w3wpChildRule classifies a child process created by the IIS worker.
type w3wpChildRule struct {
	class      core.EvidenceClass
	risk       core.RiskLevel
	confidence int
	rationale  string
}

// w3wpChildRules maps child basenames (parent w3wp.exe) to a class. csc, vbc
// and cvtres are created by ASP.NET dynamic compilation during normal
// operation, so they stay CONTEXT.
var w3wpChildRules = func() map[string]w3wpChildRule {
	recon := w3wpChildRule{core.EvidenceForensicTrace, core.RiskCritical, 85,
		"Web worker processes rarely create reconnaissance or transfer utilities in legitimate applications."}
	shell := w3wpChildRule{core.EvidenceForensicTrace, core.RiskHigh, 75,
		"Some legitimate applications start a shell from the web worker (report engines, legacy integrations); verify against the application's expected behavior."}
	build := w3wpChildRule{core.EvidenceAnomaly, core.RiskHigh, 70,
		"MSBuild under the web worker is unusual; benign frequency is not yet measured."}
	compile := w3wpChildRule{core.EvidenceContext, core.RiskInfo, 40,
		"ASP.NET dynamic compilation creates compiler processes from the web worker during normal operation."}
	rules := map[string]w3wpChildRule{}
	for _, n := range []string{"whoami", "certutil", "mshta", "curl", "bitsadmin", "net", "nltest"} {
		rules[n+".exe"] = recon
	}
	for _, n := range []string{"cmd", "powershell", "pwsh"} {
		rules[n+".exe"] = shell
	}
	rules["msbuild.exe"] = build
	for _, n := range []string{"csc", "vbc", "cvtres"} {
		rules[n+".exe"] = compile
	}
	return rules
}()

// w3wpChildSourceLog names the query that holds the records, so findings
// that aggregate several events still carry a source locator.
const w3wpChildSourceLog = "Security log, EventID 4688, trailing 7 days (wevtutil qe Security)"

type w3wpChildAgg struct {
	count         int
	first, last   time.Time
	lastRecord    uint64
	sampleRecords []uint64
	identities    map[string]bool
}

// w3wpChildFindings reports child processes whose 4688 ParentProcessName is
// w3wp.exe, one finding per child basename. It reads the same events as the
// PowerShell summary; it never issues another query. A 4688 record shows that
// a process was created, not that its command succeeded.
func w3wpChildFindings(events []evt) ([]core.Finding, error) {
	withParent := 0
	aggs := map[string]*w3wpChildAgg{}
	for _, event := range events {
		image := strings.TrimSpace(dataOr(event, "NewProcessName"))
		if image == "" {
			continue
		}
		parent := strings.TrimSpace(dataOr(event, "ParentProcessName"))
		if parent == "" {
			continue
		}
		withParent++
		if !strings.EqualFold(filepath.Base(parent), "w3wp.exe") {
			continue
		}
		child := strings.ToLower(filepath.Base(image))
		if _, ok := w3wpChildRules[child]; !ok {
			continue
		}
		a := aggs[child]
		if a == nil {
			a = &w3wpChildAgg{identities: map[string]bool{}}
			aggs[child] = a
		}
		a.count++
		if event.RecordID != 0 && len(a.sampleRecords) < 3 {
			a.sampleRecords = append(a.sampleRecords, event.RecordID)
		}
		if when, err := time.Parse(time.RFC3339Nano, event.Time); err == nil {
			if a.first.IsZero() || when.Before(a.first) {
				a.first = when
			}
			if when.After(a.last) {
				a.last, a.lastRecord = when, event.RecordID
			}
		}
		if user := strings.TrimSpace(dataOr(event, "SubjectUserName")); user != "" {
			a.identities[user] = true
		}
	}
	var coverageErr error
	if len(events) > 0 && withParent == 0 {
		coverageErr = core.NewPartialCoverageError(false,
			"Security 4688 records carry no ParentProcessName; web worker child processes could not be observed")
	}
	children := make([]string, 0, len(aggs))
	for child := range aggs {
		children = append(children, child)
	}
	sort.Strings(children)
	findings := make([]core.Finding, 0, len(children))
	for _, child := range children {
		a, rule := aggs[child], w3wpChildRules[child]
		identities := make([]string, 0, len(a.identities))
		for id := range a.identities {
			identities = append(identities, id)
		}
		sort.Strings(identities)
		f := core.NewFinding(moduleName, rule.risk,
			fmt.Sprintf("IIS worker w3wp.exe process created %s (%d event(s))", child, a.count),
			fmt.Sprintf("Security 4688 records show w3wp.exe as the parent of %s. The record shows the process was created; it does not show what the process did or whether its command succeeded. %s", child, rule.rationale))
		f.Kind = "eventlog.w3wp_child_process_created"
		f.EvidenceClass = rule.class
		f.Confidence = rule.confidence
		f.Details = map[string]any{
			"event_id": 4688, "source_channel": "Security", "parent_image": "w3wp.exe",
			"child_image": child, "event_count": a.count, "sample_record_ids": a.sampleRecords,
			"app_pool_identities": identities, "queried_events": len(events),
			core.LocatorSourceLog: w3wpChildSourceLog,
			"time_semantics":      "first and last matched process creation in queried records",
		}
		if !a.first.IsZero() {
			f.Details["first_seen"] = a.first.UTC().Format(time.RFC3339)
			f.Details["last_seen"] = a.last.UTC().Format(time.RFC3339)
			last := a.last
			f.ObservedAt = &last
		}
		if a.count == 1 && a.lastRecord != 0 {
			f.RawObservationID = fmt.Sprintf("Security:4688:%d", a.lastRecord)
		}
		if rule.class == core.EvidenceContext {
			f.Remediation = "No action on its own; relevant only alongside other web worker evidence in the same time window."
		} else {
			f.Remediation = "Preserve the 4688 records; identify the site from the app pool identity, then review its IIS logs, Temporary ASP.NET Files and webroot changes around the event time before response action."
		}
		findings = append(findings, f)
	}
	return findings, coverageErr
}
