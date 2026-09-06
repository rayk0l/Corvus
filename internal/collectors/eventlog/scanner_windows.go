//go:build windows

package eventlog

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	var sourceErrors []error
	for _, probe := range []struct {
		log string
		id  int
	}{
		{"Security", 4625}, {"System", 7045},
		{"Microsoft-Windows-PowerShell/Operational", 4104},
	} {
		if _, err := queryEvents(ctx, probe.log, []int{probe.id}, 1); err != nil {
			sourceErrors = append(sourceErrors, fmt.Errorf("%s: %w", probe.log, err))
		}
	}

	findings = append(findings, s.scanSecurityLog(ctx)...)
	findings = append(findings, s.scanSystemLog(ctx)...)
	findings = append(findings, s.scanPowerShellLog(ctx, cfg.IncludeSensitive)...)
	return findings, errors.Join(sourceErrors...)
}

func mkF(risk core.RiskLevel, title, desc, mitre string, details map[string]any) core.Finding {
	f := core.NewFinding(moduleName, risk, title, desc)
	switch details["event_id"] {
	case 4625, 4720, 7045:
		f.EvidenceClass = core.EvidenceForensicTrace
	case 4732:
		f.EvidenceClass = core.EvidenceAnomaly
	case 104, 1102:
		f.Kind = "eventlog.log_cleared"
		f.EvidenceClass = core.EvidenceMaliciousBehavior
	}
	if details["event_id"] == 7045 {
		f.Kind = "eventlog.service_installed"
	}
	f.Confidence = 75
	f.Details = details
	f.MitreID = mitre
	return f
}

// scanSecurityLog: brute force (4625), new accounts (4720),
// admin group changes (4732).
func (s *Scanner) scanSecurityLog(ctx context.Context) []core.Finding {
	var out []core.Finding

	// ---- Brute force detection (4625) ----
	events, err := queryEvents(ctx, "Security", []int{4625}, 500)
	if err != nil {
		return nil // no admin → Security log unreadable
	}
	if len(events) >= 10 {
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
		title := fmt.Sprintf("Brute force pattern: %d failed logins in 7 days", len(events))
		desc := "Multiple failed logon attempts detected."
		if worstCount >= 10 {
			title = fmt.Sprintf("Brute force detected: %d failed logins for '%s'",
				worstCount, worstAcct)
			desc = fmt.Sprintf("Account '%s' received %d failed logons.", worstAcct, worstCount)
		}
		f := mkF(risk, title, desc, "T1110", map[string]any{
			"event_id":          4625,
			"total_failed":      len(events),
			"worst_account":     worstAcct,
			"worst_count":       worstCount,
			"distinct_accounts": len(perAccount),
		})
		out = append(out, f)
	}

	// ---- New user accounts (4720) ----
	newUsers, _ := queryEvents(ctx, "Security", []int{4720}, 50)
	for _, e := range newUsers {
		name := dataOr(e, "TargetUserName")
		if name == "" || name == "-" {
			continue
		}
		out = append(out, mkF(core.RiskMedium,
			fmt.Sprintf("New user account created: %s", name),
			fmt.Sprintf("Account '%s' was created within the last 7 days.", name),
			"T1136.001",
			map[string]any{"event_id": 4720, "account": name, "when": e.Time}))
	}

	// ---- Admin group changes (4732) ----
	adminAdds, _ := queryEvents(ctx, "Security", []int{4732}, 50)
	for _, e := range adminAdds {
		member := dataOr(e, "MemberName", "TargetUserName")
		group := dataOr(e, "TargetUserName") // group SID-name when resolved
		if member == "" || member == "-" {
			member = "unknown member"
		}
		out = append(out, mkF(core.RiskHigh,
			fmt.Sprintf("User added to privileged group: %s", member),
			fmt.Sprintf("'%s' was added to group '%s'. Verify this was authorized.",
				member, group),
			"T1078.002",
			map[string]any{"event_id": 4732, "member": member, "group": group, "when": e.Time}))
	}

	return out
}

// scanSystemLog: service installs (7045) + log clearing (1102/104).
func (s *Scanner) scanSystemLog(ctx context.Context) []core.Finding {
	var out []core.Finding

	services, err := queryEvents(ctx, "System", []int{7045}, 100)
	if err == nil {
		for _, e := range services {
			name := dataOr(e, "ServiceName")
			path := dataOr(e, "ImagePath", "ImagePathName")
			lower := strings.ToLower(path)
			risk := core.RiskMedium
			note := ""
			if strings.Contains(lower, "\\temp\\") ||
				strings.Contains(lower, "\\appdata\\") ||
				strings.Contains(lower, "/tmp/") {
				risk = core.RiskHigh
				note = " — binary path is user-writable!"
			}
			f := mkF(risk,
				fmt.Sprintf("New service installed: %s", name),
				fmt.Sprintf("Service '%s' (%s) installed in the last 7 days%s.",
					name, path, note),
				"T1543.003",
				map[string]any{
					"event_id": 7045, "service": name,
					"image_path": path, "when": e.Time,
				})
			if risk == core.RiskHigh {
				// A service installation becomes threat-bearing only when the
				// executable path adds materially suspicious context.
				f.EvidenceClass = core.EvidenceMaliciousBehavior
			}
			out = append(out, f)
		}
	}

	clears, err := queryEvents(ctx, "System", []int{104}, 10)
	if err == nil && len(clears) > 0 {
		e := clears[0]
		out = append(out, mkF(core.RiskCritical,
			"System event log was cleared",
			"The System event log was cleared recently. Attackers clear logs "+
				"to cover their tracks.",
			"T1070.001",
			map[string]any{"event_id": 104, "when": e.Time}))
	}

	return out
}

// scanPowerShellLog: script block logging content (4104) + config gap.
func (s *Scanner) scanPowerShellLog(ctx context.Context, includeSensitive bool) []core.Finding {
	var out []core.Finding

	blocks, err := queryEvents(ctx, "Microsoft-Windows-PowerShell/Operational",
		[]int{4104}, 200)
	if err != nil {
		// Config-gap check still valuable
		gl := runWevtutil(ctx, "gl", "Microsoft-Windows-PowerShell/Operational")
		if gl != "" && strings.Contains(strings.ToLower(gl), "enabled: false") {
			out = append(out, mkF(core.RiskInfo,
				"PowerShell ScriptBlock Logging not configured",
				"Script block logging is disabled; malicious in-memory PowerShell "+
					"activity leaves no trace. Enable via Group Policy.",
				"T1562.001",
				map[string]any{"gap": "scriptblock_logging_disabled"}))
		}
		return out
	}

	suspiciousTokens := []string{
		"invoke-expression", "downloadstring", "-encodedcommand",
		"frombase64string", "add-type", "amsiutils", "invoke-mimikatz",
		"net.webclient", "start-process -windowstyle hidden",
	}
	counts := map[string]int{}
	sample := ""
	for _, e := range blocks {
		text := strings.ToLower(dataOr(e, "ScriptBlockText"))
		for _, tok := range suspiciousTokens {
			if strings.Contains(text, tok) {
				counts[tok]++
				if sample == "" {
					sample = dataOr(e, "ScriptBlockText")
				}
			}
		}
	}
	if len(counts) > 0 {
		tokens := make([]string, 0, len(counts))
		total := 0
		for k, c := range counts {
			tokens = append(tokens, fmt.Sprintf("%s ×%d", k, c))
			total += c
		}
		desc := fmt.Sprintf("Matched tokens: %s.", strings.Join(tokens, ", "))
		if includeSensitive {
			desc += " Sample: " + truncate(sample, 200)
		}
		f := mkF(core.RiskMedium,
			fmt.Sprintf("Suspicious PowerShell script blocks logged (%d)", total),
			desc,
			"T1059.001",
			map[string]any{"matched_tokens": counts, "total_blocks": total})
		// The current token matcher is intentionally treated as a trace,
		// not standalone compromise evidence, until token-specific rules are
		// calibrated against benign administrative PowerShell.
		f.EvidenceClass = core.EvidenceForensicTrace
		out = append(out, f)
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
