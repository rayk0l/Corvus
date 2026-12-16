// Package process implements the running-process collector with
// command-line observations for LOLBins and user-location processes.
//
// Port of legacy-python/src/scanners/process_scanner.py CHECK 4/5.
package process

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	gprocess "github.com/shirou/gopsutil/v4/process"
)

const moduleName = "process_scanner"

type cmdlinePattern struct {
	re            *regexp.Regexp
	description   string
	kind          string
	evidenceClass core.EvidenceClass
	risk          core.RiskLevel
	confidence    int
	mitre         string
}

func mustSupportingPattern(expr, kind, desc string) cmdlinePattern {
	return cmdlinePattern{
		re:            regexp.MustCompile(`(?i)` + expr),
		description:   desc,
		kind:          kind,
		evidenceClass: core.EvidenceContext,
		risk:          core.RiskInfo,
		confidence:    80,
	}
}

func mustPattern(expr, desc string, risk core.RiskLevel, mitre string) cmdlinePattern {
	return cmdlinePattern{
		re:            regexp.MustCompile(`(?i)` + expr),
		description:   desc,
		kind:          "process.command_line_pattern",
		evidenceClass: core.EvidenceAnomaly,
		risk:          risk,
		confidence:    65,
		mitre:         mitre,
	}
}

// lolbinPatterns maps binary basename (no extension, lowercase) to
// command-line signatures. LOLBins carry OS trust by nature and are analysed.
var lolbinPatterns = map[string][]cmdlinePattern{
	"certutil": {
		mustPattern(`-urlcache`, "Certutil -urlcache option", core.RiskHigh, "T1105"),
		mustPattern(`-encode\b`, "Certutil -encode option", core.RiskMedium, "T1140"),
		mustPattern(`-decode\b`, "Certutil -decode option", core.RiskHigh, "T1140"),
	},
	"mshta": {
		mustPattern(`javascript:`, "MSHTA javascript: argument", core.RiskHigh, "T1218.005"),
		mustPattern(`vbscript:`, "MSHTA vbscript: argument", core.RiskHigh, "T1218.005"),
		mustPattern(`https?://`, "MSHTA URL argument", core.RiskHigh, "T1218.005"),
	},
	"rundll32": {
		mustPattern(`javascript:`, "Rundll32 javascript: argument", core.RiskHigh, "T1218.011"),
		mustPattern(`\\temp\\|\\tmp\\|\\appdata\\|/temp/|/tmp/`,
			"Rundll32 command line references a user-writable path", core.RiskHigh, "T1218.011"),
		mustPattern(`shell32\.dll.*#\d+`, "Rundll32 shell32 ordinal argument", core.RiskMedium, "T1218.011"),
	},
	"regsvr32": {
		mustPattern(`/s\s+/n\s+/u\s+/i:`, "Regsvr32 scriptlet option sequence", core.RiskHigh, "T1218.010"),
		mustPattern(`scrobj\.dll`, "Regsvr32 scrobj.dll reference", core.RiskHigh, "T1218.010"),
		mustPattern(`https?://`, "Regsvr32 URL argument", core.RiskHigh, "T1218.010"),
	},
	"bitsadmin": {
		mustSupportingPattern(`/transfer\b`, "process.bitsadmin_transfer", "BitsAdmin /transfer option"),
		mustPattern(`/create\b.*(?:/addfile|/setnotifycmdline)`, "BitsAdmin job configuration options", core.RiskHigh, "T1197"),
	},
	"wmic": {
		mustPattern(`process\s+call\s+create`, "WMIC process call create syntax", core.RiskHigh, "T1047"),
		mustPattern(`format\s*:\s*"?https?://`, "WMIC remote XSL URL argument", core.RiskHigh, "T1220"),
	},
	"powershell": {
		mustPattern(`-enc\b|-encodedcommand\b`, "Encoded PowerShell command", core.RiskHigh, "T1059.001"),
		mustPattern(`\bIEX\b|invoke-expression`, "Invoke-Expression (IEX)", core.RiskHigh, "T1059.001"),
		mustSupportingPattern(`downloadstring|downloadfile|invoke-webrequest`, "process.powershell_network_method", "PowerShell network-capable method name text"),
		mustPattern(`-w\s+hidden|-windowstyle\s+hidden`, "PowerShell hidden-window option", core.RiskMedium, "T1564.003"),
		mustSupportingPattern(`-nop\b|-noprofile\b`, "process.powershell_no_profile", "PowerShell no-profile flag"),
		mustPattern(`-e\s+[A-Za-z0-9+/=]{40,}`, "Long encoded PowerShell argument", core.RiskHigh, "T1059.001"),
		mustSupportingPattern(`frombase64string`, "process.powershell_frombase64string", "PowerShell FromBase64String text"),
	},
	"cmd": {
		mustPattern(`/c\s+.*(?:powershell|wscript|cscript|mshta|certutil|bitsadmin)`,
			"CMD command line references interpreter/LOLBin", core.RiskHigh, "T1059.003"),
		mustSupportingPattern(`/c\s+.*(?:echo\s.*\|)`, "process.cmd_echo_pipe", "CMD echo pipeline syntax"),
	},
}

// generalPatterns applies to non-LOLBin processes launched from
// user-writable paths (conservative subset until signature checks land
// in Phase 3 — prevents URL/Base64 noise from every signed binary).
var generalPatterns = []cmdlinePattern{
	mustSupportingPattern(`[A-Za-z0-9+/=]{100,}`, "process.general_userland_base64like", "Long Base64-like text in command line"),
	mustSupportingPattern(`-hidden|-windowstyle\s+hidden`, "process.general_userland_hidden", "Hidden-window option text in command line"),
}

type processHandle interface {
	PID() int32
	Name(context.Context) (string, error)
	Cmdline(context.Context) (string, error)
	Exe(context.Context) (string, error)
	CreateTime(context.Context) (int64, error)
	VerifyCreateTime(context.Context) (int64, error)
}

type processLister func(context.Context) ([]processHandle, error)

type Scanner struct {
	list processLister
	now  func() time.Time
}

type systemProcess struct{ process *gprocess.Process }

func (p systemProcess) PID() int32 { return p.process.Pid }
func (p systemProcess) Name(ctx context.Context) (string, error) {
	return p.process.NameWithContext(ctx)
}
func (p systemProcess) Cmdline(ctx context.Context) (string, error) {
	return p.process.CmdlineWithContext(ctx)
}
func (p systemProcess) Exe(ctx context.Context) (string, error) {
	return p.process.ExeWithContext(ctx)
}
func (p systemProcess) CreateTime(ctx context.Context) (int64, error) {
	return p.process.CreateTimeWithContext(ctx)
}
func (p systemProcess) VerifyCreateTime(ctx context.Context) (int64, error) {
	fresh, err := gprocess.NewProcessWithContext(ctx, p.process.Pid)
	if err != nil {
		return 0, err
	}
	return fresh.CreateTimeWithContext(ctx)
}

func listSystemProcesses(ctx context.Context) ([]processHandle, error) {
	processes, err := gprocess.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	handles := make([]processHandle, 0, len(processes))
	for _, process := range processes {
		handles = append(handles, systemProcess{process: process})
	}
	return handles, nil
}

func New() *Scanner {
	return &Scanner{list: listSystemProcesses, now: func() time.Time { return time.Now().UTC() }}
}

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// binKey normalises a process name to the LOLBin table key ("POWERSHELL.EXE" -> "powershell").
func binKey(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.TrimSuffix(n, ".exe")
	return n
}

// analyseCmdline runs the pattern tables over one command line.
func analyseCmdline(binName, cmdline, exePath string) []core.Finding {
	if strings.TrimSpace(cmdline) == "" {
		return nil
	}
	key := binKey(binName)
	patterns, isLolbin := lolbinPatterns[key]

	var out []core.Finding
	emit := func(p cmdlinePattern) {
		title := fmt.Sprintf("Suspicious cmdline (%s): %s", key, p.description)
		description := fmt.Sprintf("'%s' invoked with pattern '%s'.", binName, p.description)
		kind := "process.suspicious_cmdline"
		confidence := 80
		if p.evidenceClass != "" {
			title = fmt.Sprintf("Command-line syntax observed (%s): %s", key, p.description)
			description = fmt.Sprintf("The observed command line for running process '%s' contains text matching '%s'.", binName, p.description)
			kind = p.kind
			confidence = p.confidence
		}
		f := core.NewFinding(moduleName, p.risk, title, description)
		f.Kind = kind
		if p.evidenceClass != "" {
			f.EvidenceClass = p.evidenceClass
		}
		f.Confidence = confidence
		f.Details = map[string]any{
			"process": binName,
			"pattern": p.description,
			"cmdline": truncate(cmdline, 500),
		}
		if exePath != "" {
			f.Details["exe_path"] = exePath
		}
		if p.evidenceClass == "" {
			f.Details["detection"] = map[bool]string{true: "LOLBin Abuse", false: "General Suspicious"}[isLolbin]
		}
		f.MitreID = p.mitre
		if p.evidenceClass != "" {
			f.Remediation = "Review whether this command-line syntax is expected for the process."
		} else {
			f.Remediation = "Verify the legitimacy of this command line."
		}
		out = append(out, f)
	}

	for _, p := range patterns {
		if p.re.MatchString(cmdline) {
			emit(p)
		}
	}
	if !isLolbin && collectorutil.IsSuspiciousUserlandPath(exePath) {
		for _, p := range generalPatterns {
			if p.re.MatchString(cmdline) {
				emit(p)
			}
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func applySensitiveEvidencePolicy(f *core.Finding, includeSensitive bool) {
	if includeSensitive || f.Details == nil {
		return
	}
	if _, present := f.Details["cmdline"]; present {
		f.Details["cmdline"] = "[redacted; rerun with --include-sensitive-evidence]"
	}
}

type processObservation struct {
	rawObservationID           string
	observedAt                 time.Time
	pid                        int32
	startTime                  *time.Time
	name                       string
	cmdline                    string
	exePath                    string
	processMetadataUnavailable []string
}

func collectProcessObservation(ctx context.Context, handle processHandle, rawID string, identityNotAfter time.Time) processObservation {
	observation := processObservation{
		rawObservationID: rawID,
		pid:              handle.PID(),
	}
	if name, err := handle.Name(ctx); err == nil && name != "" {
		observation.name = name
	} else {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "process_name")
	}
	if startMS, err := handle.CreateTime(ctx); err == nil && startMS > 0 {
		start := time.UnixMilli(startMS).UTC()
		observation.startTime = &start
	} else {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable,
			"command_line", "executable_path", "process_identity", "process_start_time")
		sort.Strings(observation.processMetadataUnavailable)
		return observation
	}
	if cmdline, err := handle.Cmdline(ctx); err == nil {
		observation.cmdline = cmdline
	} else {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "command_line")
	}
	if exePath, err := handle.Exe(ctx); err == nil && exePath != "" {
		observation.exePath = exePath
	} else {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "executable_path")
	}
	if observation.startTime != nil {
		verifiedMS, err := handle.VerifyCreateTime(ctx)
		if err != nil || verifiedMS <= 0 || observation.startTime.After(identityNotAfter) ||
			!observation.startTime.Equal(time.UnixMilli(verifiedMS).UTC()) {
			observation.startTime, observation.name, observation.cmdline, observation.exePath = nil, "", "", ""
			observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "process_identity")
		}
	}
	sort.Strings(observation.processMetadataUnavailable)
	return observation
}

func analyseProcessObservation(observation processObservation) []core.Finding {
	findings := analyseCmdline(observation.name, observation.cmdline, observation.exePath)
	for i := range findings {
		pid := observation.pid
		findings[i].ProcessID = &pid
		if observation.startTime != nil {
			start := observation.startTime.UTC()
			findings[i].ProcessStartTime = &start
		}
		observedAt := observation.observedAt.UTC()
		findings[i].ObservedAt = &observedAt
		findings[i].RawObservationID = observation.rawObservationID
		findings[i].ProcessName = observation.name
		findings[i].ExecutablePath = observation.exePath
		findings[i].ProcessMetadataUnavailable = append([]string(nil), observation.processMetadataUnavailable...)
	}
	return findings
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	list := s.list
	if list == nil {
		list = listSystemProcesses
	}
	now := s.now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	processes, err := list(ctx)
	if err != nil {
		return nil, err
	}

	findings := make([]core.Finding, 0)
	incompleteObservations := 0
	minimumIdentityAvailable := true
	for index, process := range processes {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		identityNotAfter := now().UTC()
		observation := collectProcessObservation(ctx, process, fmt.Sprintf("process:%06d", index+1), identityNotAfter)
		observation.observedAt = now().UTC()
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		if len(observation.processMetadataUnavailable) > 0 {
			incompleteObservations++
		}
		if observation.pid <= 0 || strings.TrimSpace(observation.name) == "" {
			minimumIdentityAvailable = false
		}
		for _, f := range analyseProcessObservation(observation) {
			applySensitiveEvidencePolicy(&f, cfg.IncludeSensitive)
			findings = append(findings, f)
		}
	}
	if err := ctx.Err(); err != nil {
		return findings, err
	}
	if incompleteObservations > 0 {
		assessmentSufficient := len(processes) > 0 && minimumIdentityAvailable &&
			incompleteObservations*20 <= len(processes)
		return findings, core.NewPartialCoverageError(assessmentSufficient,
			"process metadata unavailable for %d of %d observations", incompleteObservations, len(processes))
	}
	return findings, nil
}
