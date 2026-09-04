// Package process implements the running-process collector with
// LOLBin command-line abuse detection.
//
// Port of legacy-python/src/scanners/process_scanner.py CHECK 4/5 —
// the pattern tables are preserved 1:1 so parity tests stay valid.
package process

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/shirou/gopsutil/v4/process"
)

const moduleName = "process_scanner"

type cmdlinePattern struct {
	re          *regexp.Regexp
	description string
	risk        core.RiskLevel
	mitre       string
}

func mustPattern(expr, desc string, risk core.RiskLevel, mitre string) cmdlinePattern {
	return cmdlinePattern{
		re:          regexp.MustCompile(`(?i)` + expr),
		description: desc,
		risk:        risk,
		mitre:       mitre,
	}
}

// lolbinPatterns maps binary basename (no extension, lowercase) to abuse
// signatures. LOLBins carry OS-trust by nature — always analysed.
var lolbinPatterns = map[string][]cmdlinePattern{
	"certutil": {
		mustPattern(`-urlcache`, "Certutil URL cache download", core.RiskHigh, "T1105"),
		mustPattern(`-encode\b`, "Certutil encode (data obfuscation)", core.RiskMedium, "T1140"),
		mustPattern(`-decode\b`, "Certutil decode (payload staging)", core.RiskHigh, "T1140"),
	},
	"mshta": {
		mustPattern(`javascript:`, "MSHTA javascript execution", core.RiskHigh, "T1218.005"),
		mustPattern(`vbscript:`, "MSHTA vbscript execution", core.RiskHigh, "T1218.005"),
		mustPattern(`https?://`, "MSHTA remote HTA fetch", core.RiskHigh, "T1218.005"),
	},
	"rundll32": {
		mustPattern(`javascript:`, "Rundll32 javascript execution", core.RiskHigh, "T1218.011"),
		mustPattern(`\\temp\\|\\tmp\\|\\appdata\\|/temp/|/tmp/`,
			"Rundll32 loading DLL from suspicious path", core.RiskHigh, "T1218.011"),
		mustPattern(`shell32\.dll.*#\d+`, "Rundll32 shell32 ordinal call", core.RiskMedium, "T1218.011"),
	},
	"regsvr32": {
		mustPattern(`/s\s+/n\s+/u\s+/i:`, "Regsvr32 squiblydoo (scriptlet execution)", core.RiskHigh, "T1218.010"),
		mustPattern(`scrobj\.dll`, "Regsvr32 COM scriptlet loading", core.RiskHigh, "T1218.010"),
		mustPattern(`https?://`, "Regsvr32 remote scriptlet fetch", core.RiskHigh, "T1218.010"),
	},
	"bitsadmin": {
		mustPattern(`/transfer\b`, "BitsAdmin file transfer", core.RiskHigh, "T1197"),
		mustPattern(`/create\b.*(?:/addfile|/setnotifycmdline)`, "BitsAdmin job with execution", core.RiskHigh, "T1197"),
	},
	"wmic": {
		mustPattern(`process\s+call\s+create`, "WMIC remote process creation", core.RiskHigh, "T1047"),
		mustPattern(`format\s*:\s*"?https?://`, "WMIC XSL script execution", core.RiskHigh, "T1220"),
	},
	"powershell": {
		mustPattern(`-enc\b|-encodedcommand\b`, "Encoded PowerShell command", core.RiskHigh, "T1059.001"),
		mustPattern(`\bIEX\b|invoke-expression`, "Invoke-Expression (IEX)", core.RiskHigh, "T1059.001"),
		mustPattern(`downloadstring|downloadfile|invoke-webrequest`, "PowerShell network download", core.RiskHigh, "T1105"),
		mustPattern(`-w\s+hidden|-windowstyle\s+hidden`, "Hidden PowerShell window", core.RiskMedium, "T1564.003"),
		mustPattern(`-nop\b|-noprofile\b`, "PowerShell no-profile flag", core.RiskMedium, "T1059.001"),
		mustPattern(`-e\s+[A-Za-z0-9+/=]{40,}`, "Large encoded PowerShell payload", core.RiskHigh, "T1059.001"),
		mustPattern(`frombase64string`, "Base64 string decoding", core.RiskHigh, "T1059.001"),
	},
	"cmd": {
		mustPattern(`/c\s+.*(?:powershell|wscript|cscript|mshta|certutil|bitsadmin)`,
			"CMD spawning interpreter/LOLBin", core.RiskHigh, "T1059.003"),
		mustPattern(`/c\s+.*(?:echo\s.*\|)`, "CMD pipe chain (potential obfuscation)", core.RiskMedium, "T1059.003"),
	},
}

// generalSuspicious applies to non-LOLBin processes launched from
// user-writable paths (conservative subset until signature checks land
// in Phase 3 — prevents URL/Base64 noise from every signed binary).
var generalSuspicious = []cmdlinePattern{
	mustPattern(`[A-Za-z0-9+/=]{100,}`, "Long Base64-like argument (possible encoded payload)", core.RiskMedium, "T1027"),
	mustPattern(`https?://`, "URL in process command line", core.RiskMedium, "T1105"),
	mustPattern(`-hidden|-windowstyle\s+hidden`, "Hidden window execution", core.RiskMedium, "T1564.003"),
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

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
		f := core.NewFinding(moduleName, p.risk,
			fmt.Sprintf("Suspicious cmdline (%s): %s", key, p.description),
			fmt.Sprintf("'%s' invoked with pattern '%s'.", binName, p.description))
		f.Kind = "process.suspicious_cmdline"
		f.Confidence = 80
		f.Details = map[string]any{
			"process":   binName,
			"pid_hint":  key,
			"pattern":   p.description,
			"cmdline":   truncate(cmdline, 500),
			"exe_path":  exePath,
			"detection": map[bool]string{true: "LOLBin Abuse", false: "General Suspicious"}[isLolbin],
		}
		f.MitreID = p.mitre
		f.Remediation = "Verify the legitimacy of this command line."
		out = append(out, f)
	}

	for _, p := range patterns {
		if p.re.MatchString(cmdline) {
			emit(p)
		}
	}
	if !isLolbin && collectorutil.IsSuspiciousUserlandPath(exePath) {
		for _, p := range generalSuspicious {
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

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}

	findings := make([]core.Finding, 0)
	dedup := make(map[string]bool) // bin|pattern-desc

	for _, p := range procs {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		name, err := p.Name()
		if err != nil || name == "" {
			continue
		}
		cmdline, _ := p.Cmdline() // access-denied -> empty, skip silently
		exePath, _ := p.Exe()

		for _, f := range analyseCmdline(name, cmdline, exePath) {
			if !cfg.IncludeSensitive {
				f.Details["cmdline"] = "[redacted; rerun with --include-sensitive-evidence]"
			}
			k := binKey(name) + "|" + f.Details["pattern"].(string)
			if dedup[k] {
				continue
			}
			dedup[k] = true
			findings = append(findings, f)
		}
	}
	return findings, nil
}
