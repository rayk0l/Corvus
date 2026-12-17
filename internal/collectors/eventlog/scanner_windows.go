//go:build windows

package eventlog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	security, securityErr := s.scanSecurityLog(ctx)
	processCreation, processCreationErr := s.scanProcessCreationLog(ctx)
	system, systemErr := s.scanSystemLog(ctx)
	powershell, powershellErr := s.scanPowerShellLogs(ctx, cfg.IncludeSensitive)
	findings = append(findings, security...)
	findings = append(findings, processCreation...)
	findings = append(findings, system...)
	findings = append(findings, powershell...)
	return findings, eventSourceCoverageError(ctx, securityErr, processCreationErr, systemErr, powershellErr)
}

func eventSourceCoverageError(ctx context.Context, sources ...error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	joined := errors.Join(sources...)
	if joined == nil {
		return nil
	}
	for _, sourceErr := range sources {
		if sourceErr == nil {
			return core.NewPartialCoverageError(false, "event log source unavailable: %v", joined)
		}
	}
	return joined
}

func mkF(risk core.RiskLevel, title, desc, mitre string, details map[string]any) core.Finding {
	f := core.NewFinding(moduleName, risk, title, desc)
	switch details["event_id"] {
	case 4625, 104, 1102:
		f.EvidenceClass = core.EvidenceAnomaly
	case 4720, 4732, 7045:
		f.EvidenceClass = core.EvidenceContext
	}
	if details["event_id"] == 104 || details["event_id"] == 1102 {
		f.Kind = "eventlog.log_cleared"
	}
	if details["event_id"] == 7045 {
		f.Kind = "eventlog.service_installed"
	}
	f.Confidence = 75
	f.Details = details
	f.MitreID = mitre
	if when, ok := details["when"].(string); ok && when != "" {
		if observed, err := time.Parse(time.RFC3339Nano, when); err == nil {
			f.ObservedAt = &observed
		}
	}
	return f
}

func classifyServiceImagePath(path string) (core.EvidenceClass, core.RiskLevel) {
	normalized := strings.ToLower(strings.TrimSpace(path))
	for _, prefix := range []string{`\??\`, `\\?\`} {
		normalized = strings.TrimPrefix(normalized, prefix)
	}
	if strings.HasPrefix(normalized, `"`) {
		normalized = strings.TrimPrefix(normalized, `"`)
		end := strings.Index(normalized, `"`)
		if end < 0 {
			return core.EvidenceAnomaly, core.RiskHigh
		}
		normalized = normalized[:end]
	} else {
		executableEnd := -1
		for _, suffix := range []string{".exe", ".dll", ".sys", ".com"} {
			if at := strings.Index(normalized, suffix); at >= 0 && (executableEnd < 0 || at+len(suffix) < executableEnd) {
				executableEnd = at + len(suffix)
			}
		}
		if executableEnd > 0 {
			executable := normalized[:executableEnd]
			if strings.ContainsAny(executable, " \t") {
				return core.EvidenceAnomaly, core.RiskHigh
			}
			normalized = executable
		}
	}
	if normalized == "" || strings.Contains(normalized, `\appdata\`) ||
		strings.Contains(normalized, `\temp\`) || strings.Contains(normalized, `/tmp/`) ||
		!strings.Contains(normalized, `:\`) &&
			!strings.HasPrefix(normalized, `%systemroot%\`) &&
			!strings.HasPrefix(normalized, `%windir%\`) &&
			!strings.HasPrefix(normalized, `%programfiles%\`) &&
			!strings.HasPrefix(normalized, `%programfiles(x86)%\`) &&
			!strings.HasPrefix(normalized, `\systemroot\`) {
		return core.EvidenceAnomaly, core.RiskHigh
	}
	for _, prefix := range []string{
		`c:\windows\`, `c:\program files\`, `c:\program files (x86)\`,
		`%systemroot%\`, `%windir%\`, `%programfiles%\`, `%programfiles(x86)%\`, `\systemroot\`,
	} {
		if strings.HasPrefix(normalized, prefix) {
			return core.EvidenceContext, core.RiskInfo
		}
	}
	return core.EvidenceAnomaly, core.RiskMedium
}

func serviceExecutableReference(command string) string {
	lower := strings.ToLower(command)
	end := -1
	for _, suffix := range []string{".exe", ".dll", ".sys", ".com"} {
		if at := strings.Index(lower, suffix); at >= 0 && (end < 0 || at+len(suffix) < end) {
			end = at + len(suffix)
		}
	}
	if end < 0 {
		return "[executable path unavailable]"
	}
	return strings.Trim(strings.TrimSpace(command[:end]), `"`)
}

func serviceInstallFinding(event evt) core.Finding {
	name := dataOr(event, "ServiceName")
	command := dataOr(event, "ImagePath", "ImagePathName")
	class, risk := classifyServiceImagePath(command)
	path := serviceExecutableReference(command)
	f := mkF(risk,
		fmt.Sprintf("Service installation event observed: %s", name),
		fmt.Sprintf("Windows Event 7045 recorded installation of service '%s' with image path '%s'.", name, path),
		"T1543.003",
		map[string]any{
			"event_id": 7045, "service": name,
			"image_path": path, "image_paths": []string{path},
			"event_count": 1, "when": event.Time,
		})
	f.EvidenceClass = class
	if event.RecordID != 0 {
		f.RawObservationID = fmt.Sprintf("System:7045:%d", event.RecordID)
		f.Details["record_ids"] = []uint64{event.RecordID}
	}
	if class == core.EvidenceContext {
		f.MitreID = ""
		f.Remediation = "Verify that the installed service and publisher are expected."
	} else {
		f.Remediation = "Preserve the service configuration and verify the image path, publisher, and installation source."
	}
	return f
}

// sampleRecordIDs returns up to limit non-zero EventRecordIDs, in query order,
// so an aggregated finding still points at concrete records.
func sampleRecordIDs(events []evt, limit int) []uint64 {
	ids := make([]uint64, 0, limit)
	for _, event := range events {
		if event.RecordID == 0 {
			continue
		}
		ids = append(ids, event.RecordID)
		if len(ids) == limit {
			break
		}
	}
	return ids
}

func serviceInstallFindings(events []evt) []core.Finding {
	findings := make([]core.Finding, 0, len(events))
	indexes := map[string]int{}
	for _, event := range events {
		finding := serviceInstallFinding(event)
		name, _ := finding.Details["service"].(string)
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			key, _ = finding.Details["image_path"].(string)
			key = strings.ToLower(strings.TrimSpace(key))
		}
		index, found := indexes[key]
		if !found {
			indexes[key] = len(findings)
			findings = append(findings, finding)
			continue
		}
		existing := &findings[index]
		count, _ := existing.Details["event_count"].(int)
		existing.Details["event_count"] = count + 1
		if ids, ok := finding.Details["record_ids"].([]uint64); ok {
			existingIDs, _ := existing.Details["record_ids"].([]uint64)
			if len(existingIDs) < 5 {
				existing.Details["record_ids"] = append(existingIDs, ids...)
			}
		}
		paths, _ := existing.Details["image_paths"].([]string)
		path, _ := finding.Details["image_path"].(string)
		seenPath := false
		for _, candidate := range paths {
			if strings.EqualFold(candidate, path) {
				seenPath = true
				break
			}
		}
		if !seenPath && len(paths) < 3 {
			existing.Details["image_paths"] = append(paths, path)
		}
		if finding.EvidenceClass == core.EvidenceAnomaly &&
			(existing.EvidenceClass != core.EvidenceAnomaly ||
				existing.Risk != core.RiskHigh && finding.Risk == core.RiskHigh) {
			existing.EvidenceClass = finding.EvidenceClass
			existing.Risk = finding.Risk
			existing.MitreID = finding.MitreID
			existing.Remediation = finding.Remediation
			existing.Description = finding.Description
			existing.ObservedAt = finding.ObservedAt
			existing.RawObservationID = finding.RawObservationID
			existing.Details["image_path"] = path
			existing.Details["when"] = finding.Details["when"]
		}
	}
	return findings
}

// failedLogonFinding aggregates 4625 events; nil below the reporting threshold.
func failedLogonFinding(events []evt) *core.Finding {
	if len(events) < 10 {
		return nil
	}
	perAccount := map[string]int{}
	for _, e := range events {
		acct := dataOr(e, "TargetUserName")
		if acct != "" && acct != "-" {
			perAccount[acct]++
		}
	}
	worstAcct, worstCount := "", 0
	for a, c := range perAccount {
		if c > worstCount {
			worstAcct, worstCount = a, c
		}
	}
	risk := core.RiskMedium
	if len(events) >= 30 {
		risk = core.RiskHigh
	}
	title := fmt.Sprintf("Repeated failed logon events: %d in 7 days", len(events))
	desc := "Multiple Windows 4625 failed logon events were observed. Their cause is unverified."
	if worstCount >= 10 {
		title = fmt.Sprintf("Repeated failed logon events: %d for '%s'",
			worstCount, worstAcct)
		desc = fmt.Sprintf("Account '%s' received %d failed logons.", worstAcct, worstCount)
	}
	f := mkF(risk, title, desc, "T1110", map[string]any{
		"event_id":          4625,
		"when":              events[0].Time,
		"time_semantics":    "one event in the aggregate; not the complete interval",
		"total_failed":      len(events),
		"worst_account":     worstAcct,
		"worst_count":       worstCount,
		"distinct_accounts": len(perAccount),
		"sample_record_ids": sampleRecordIDs(events, 5),
	})
	if events[0].RecordID != 0 {
		f.RawObservationID = fmt.Sprintf("Security:4625:%d", events[0].RecordID)
	}
	return &f
}

// newAccountFinding records one 4720 account-creation event.
func newAccountFinding(e evt, name string) core.Finding {
	f := mkF(core.RiskMedium,
		fmt.Sprintf("New user account created: %s", name),
		fmt.Sprintf("Account '%s' was created within the last 7 days.", name),
		"T1136.001",
		map[string]any{"event_id": 4720, "account": name, "when": e.Time})
	if e.RecordID != 0 {
		f.RawObservationID = fmt.Sprintf("Security:4720:%d", e.RecordID)
	}
	return f
}

// scanSecurityLog: brute force (4625), new accounts (4720),
// admin group changes (4732).
func (s *Scanner) scanSecurityLog(ctx context.Context) ([]core.Finding, error) {
	var out []core.Finding
	var failures []error

	// ---- Brute force detection (4625) ----
	events, err := queryEvents(ctx, "Security", []int{4625}, 500)
	if err != nil {
		failures = append(failures, fmt.Errorf("Security 4625: %w", err))
	}
	if f := failedLogonFinding(events); f != nil {
		out = append(out, *f)
	}

	// ---- New user accounts (4720) ----
	newUsers, err := queryEvents(ctx, "Security", []int{4720}, 50)
	if err != nil {
		failures = append(failures, fmt.Errorf("Security 4720: %w", err))
	}
	for _, e := range newUsers {
		name := dataOr(e, "TargetUserName")
		if name == "" || name == "-" {
			continue
		}
		out = append(out, newAccountFinding(e, name))
	}

	// ---- Local group membership changes (4732) ----
	adminAdds, err := queryEvents(ctx, "Security", []int{4732}, 50)
	if err != nil {
		failures = append(failures, fmt.Errorf("Security 4732: %w", err))
	}
	for _, e := range adminAdds {
		out = append(out, groupMemberAddedFinding(e))
	}

	return out, errors.Join(failures...)
}

// scanSystemLog: service installs (7045) + log clearing (1102/104).
func (s *Scanner) scanSystemLog(ctx context.Context) ([]core.Finding, error) {
	var out []core.Finding
	var failures []error

	services, err := queryEvents(ctx, "System", []int{7045}, 100)
	if err == nil {
		out = append(out, serviceInstallFindings(services)...)
	} else {
		failures = append(failures, fmt.Errorf("System 7045: %w", err))
	}

	clears, err := queryEvents(ctx, "System", []int{104}, 10)
	if err == nil && len(clears) > 0 {
		out = append(out, systemLogClearFinding(clears[0]))
	}
	if err != nil {
		failures = append(failures, fmt.Errorf("System 104: %w", err))
	}

	return out, errors.Join(failures...)
}

func systemLogClearFinding(event evt) core.Finding {
	f := mkF(core.RiskMedium,
		"System event log was cleared",
		"Windows Event 104 records a System log clear. The reason and authorization are not established by this event alone.",
		"", map[string]any{"event_id": 104, "source_channel": "System", "when": event.Time})
	f.Kind = "eventlog.log_cleared"
	if event.RecordID != 0 {
		f.RawObservationID = fmt.Sprintf("System:104:%d", event.RecordID)
	}
	f.Remediation = "Confirm the clear against maintenance or incident records; preserve related event logs if unexpected."
	return f
}

// scanPowerShellLogs reads Windows PowerShell and the optional PowerShell 7 channel.
func (s *Scanner) scanPowerShellLogs(ctx context.Context, includeSensitive bool) ([]core.Finding, error) {
	const windowsChannel = "Microsoft-Windows-PowerShell/Operational"
	const coreChannel = "PowerShellCore/Operational"
	channels := []string{windowsChannel}
	listed, inventoryErr := listEventChannels(ctx)
	if inventoryErr == nil && eventChannelListed(listed, coreChannel) {
		channels = append(channels, coreChannel)
	}
	var out []core.Finding
	var failures []error
	if inventoryErr != nil {
		failures = append(failures, fmt.Errorf("event channel inventory: %w", inventoryErr))
	}
	for _, channel := range channels {
		findings, err := s.scanPowerShellChannel(ctx, channel, includeSensitive)
		out = append(out, findings...)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", channel, err))
		}
	}
	return out, errors.Join(failures...)
}

func (s *Scanner) scanPowerShellChannel(ctx context.Context, channel string, includeSensitive bool) ([]core.Finding, error) {
	var out []core.Finding
	var coverageErr error
	if gap := powerShellChannelGapFinding(runWevtutil(ctx, "gl", channel), channel); gap != nil {
		out = append(out, *gap)
		coverageErr = core.NewPartialCoverageError(false, "%s is disabled; recent 4104 coverage unavailable", channel)
	}
	const eventLimit = 1000
	blocks, err := queryEvents(ctx, channel, []int{4104}, eventLimit)
	if err != nil {
		return out, errors.Join(coverageErr, fmt.Errorf("PowerShell 4104: %w", err))
	}
	observations, analysisErr := powerShellFindingsFromEvents(ctx, blocks, includeSensitive, channel)
	out = append(out, observations...)
	analysisErr = errors.Join(coverageErr, analysisErr)
	if len(blocks) >= eventLimit {
		analysisErr = errors.Join(analysisErr, core.NewPartialCoverageError(false,
			"PowerShell 4104 query reached %d events; older records may be outside scope", eventLimit))
	}
	return out, analysisErr
}

func powerShellChannelGapFinding(config, channel string) *core.Finding {
	if !strings.Contains(strings.ToLower(config), "enabled: false") {
		return nil
	}
	f := mkF(core.RiskInfo,
		"PowerShell Operational event channel disabled",
		"The PowerShell Operational event channel is disabled, so Corvus cannot inspect 4104 records from it. Script-block logging policy was not verified.",
		"", map[string]any{"gap": "powershell_operational_channel_disabled", "source_channel": channel})
	f.Kind = "eventlog.visibility_gap"
	f.EvidenceClass = core.EvidenceContext
	f.Remediation = "Verify event-channel and script-block logging configuration before relying on PowerShell log coverage."
	return &f
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
