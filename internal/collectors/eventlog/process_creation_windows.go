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
	return findings, errors.Join(failures...)
}
