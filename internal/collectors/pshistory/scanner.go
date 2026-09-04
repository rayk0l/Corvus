// Package pshistory implements the PowerShell PSReadLine history
// collector. Faithful port of legacy SUSPICIOUS_PATTERNS including the
// always_report semantics: weak indicators surface only when combined
// with stronger ones.
package pshistory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "ps_history_scanner"

type psPattern struct {
	re     *regexp.Regexp
	desc   string
	risk   core.RiskLevel
	mitre  string
	always bool // true -> report on any occurrence
}

func p(expr, desc string, risk core.RiskLevel, mitre string, always bool) psPattern {
	return psPattern{
		re:     regexp.MustCompile(`(?i)` + expr),
		desc:   desc,
		risk:   risk,
		mitre:  mitre,
		always: always,
	}
}

var patterns = []psPattern{
	// CRITICAL — known attack tooling
	p(`invoke-mimikatz`, "Invoke-Mimikatz (credential dumping)", core.RiskCritical, "T1003.001", true),
	p(`mimikatz`, "Mimikatz reference", core.RiskCritical, "T1003.001", true),
	p(`sekurlsa`, "Sekurlsa credential access", core.RiskCritical, "T1003.001", true),
	p(`invoke-kerberoast`, "Kerberoasting attack", core.RiskCritical, "T1558.003", true),
	p(`invoke-rubeus`, "Rubeus Kerberos attack", core.RiskCritical, "T1558", true),
	p(`invoke-bloodhound|invoke-sharphound`, "BloodHound/SharpHound AD enumeration", core.RiskHigh, "T1087.002", true),
	p(`invoke-powerShelltcp`, "PowerShell TCP reverse shell", core.RiskCritical, "T1059.001", true),
	p(`invoke-shellcode|invoke-dllinjection|invoke-reflectivepeinjection`, "Process/PE injection", core.RiskCritical, "T1055", true),
	p(`invoke-tokenmanipulation|invoke-credentialinjection`, "Token/credential manipulation", core.RiskCritical, "T1134", true),
	p(`invoke-smbexec|invoke-wmiexec`, "Remote execution (SMB/WMI)", core.RiskCritical, "T1047", true),
	p(`invoke-psexec`, "PsExec via PowerShell", core.RiskHigh, "T1569.002", true),
	p(`invoke-thehash`, "Pass-the-hash attack", core.RiskCritical, "T1550.002", true),

	// Credential access
	p(`get-credential|convertto-securestring.*-asplaintext`, "Credential handling", core.RiskMedium, "T1059.001", false),
	p(`lsass.*dump|dump.*lsass`, "LSASS dump attempt", core.RiskCritical, "T1003.001", true),
	p(`sam.*dump|dump.*sam`, "SAM dump attempt", core.RiskCritical, "T1003.002", true),
	p(`ntds.*dit|dit.*ntds`, "NTDS.dit extraction", core.RiskCritical, "T1003.003", true),
	p(`dcsync`, "DCSync attack", core.RiskCritical, "T1003.006", true),
	p(`hashdump`, "Password hash dumping", core.RiskCritical, "T1003", true),

	// Download cradles
	p(`invoke-expression.*downloadstring|\(new-object.*webclient\)\.download`, "Download cradle (IEX/WebClient)", core.RiskHigh, "T1059.001", true),
	p(`invoke-webrequest.*-outfile`, "WebRequest download to file", core.RiskMedium, "T1105", false),
	p(`start-bitstransfer`, "BITS download transfer", core.RiskMedium, "T1197", false),
	p(`certutil.*-urlcache|bitsadmin.*/transfer`, "Certutil/BitsAdmin download", core.RiskHigh, "T1105", true),

	// Encoded / obfuscated
	p(`-enc(oded)?(c(ommand)?)?\s+[A-Za-z0-9+/=]{20,}`, "Encoded PowerShell command (long)", core.RiskHigh, "T1059.001", true),
	p(`\[convert\]::frombase64string`, "Base64 decoding", core.RiskHigh, "T1140", true),
	p(`iex.*\[system\.text`, "IEX with encoding manipulation", core.RiskHigh, "T1059.001", true),

	// Defense evasion
	p(`set-mppreference.*-disable(realtimemonitoring|behaviormonitoring)`, "Disable Defender monitoring", core.RiskCritical, "T1562.001", true),
	p(`add-mppreference.*-exclusion(path|process)`, "Add Defender exclusion", core.RiskHigh, "T1562.001", true),
	p(`amsiutils|amsiinitialized|amsiscanbuffer|amsi\.dll`, "AMSI bypass attempt", core.RiskCritical, "T1562.001", true),
	p(`clear-eventlog|wevtutil\s+(cl|clear)`, "Event log clearing", core.RiskHigh, "T1070.001", true),
	p(`set-executionpolicy\s+(bypass|unrestricted)`, "Execution policy bypass", core.RiskMedium, "T1059.001", false),

	// Reconnaissance
	p(`get-aduser|get-adcomputer|get-adgroup|get-addomain`, "AD enumeration", core.RiskMedium, "T1087.002", false),
	p(`get-netuser|get-netcomputer|get-netgroup|get-netdomain|get-domaincontroller|get-domaintrust`, "PowerView AD enumeration", core.RiskHigh, "T1087.002", true),
	p(`test-connection.*-count\s+\d{3,}|1\.\.255.*test-connection`, "Network sweep/ping scan", core.RiskMedium, "T1018", false),

	// Persistence
	p(`new-scheduledtask|register-scheduledtask|schtasks\s+/create`, "Scheduled task creation", core.RiskMedium, "T1053.005", false),
	p(`new-itemproperty.*\\run\b|set-itemproperty.*\\run\b`, "Registry Run key modification", core.RiskHigh, "T1547.001", true),
	p(`register-wmievent|set-wminstance`, "WMI event subscription", core.RiskHigh, "T1546.003", true),
	p(`new-service|sc\.exe\s+create`, "Service creation", core.RiskMedium, "T1543.003", false),

	// Network
	p(`new-pssession|enter-pssession|invoke-command\s+-computername`, "Remote PowerShell session", core.RiskMedium, "T1021.006", false),
	p(`new-object.*net\.sockets\.tcp(client|listener)`, "Raw TCP client/listener", core.RiskHigh, "T1095", true),
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// historyFiles resolves PSReadLine history locations per platform.
func historyFiles() []string {
	var dirs []string
	if runtime.GOOS == "windows" {
		if appdata := os.Getenv("APPDATA"); appdata != "" {
			dirs = append(dirs, filepath.Join(appdata,
				"Microsoft", "Windows", "PowerShell", "PSReadLine"))
		}
	} else {
		if home, err := os.UserHomeDir(); err == nil {
			dirs = append(dirs, filepath.Join(home,
				".local", "share", "powershell", "PSReadLine"))
		}
	}

	var names = []string{
		"ConsoleHost_history.txt",
		"Windows PowerShell ISE Host_history.txt",
		"Visual Studio Code Host_history.txt",
	}
	var files []string
	for _, d := range dirs {
		for _, n := range names {
			p := filepath.Join(d, n)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				files = append(files, p)
			}
		}
	}
	return files
}

type patternHit struct {
	count int
	line  string // first matching line sample
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	files := historyFiles()
	if len(files) == 0 {
		return nil, nil
	}
	fmt.Printf("  [i] %d history file(s)\n", len(files))

	findings := make([]core.Finding, 0)
	hits := make(map[int]*patternHit)
	totalLines := 0

	for _, fpath := range files {
		data, err := os.ReadFile(fpath)
		if err != nil || len(data) > 4*1024*1024 {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			totalLines++
			for pi, pat := range patterns {
				if pat.re.MatchString(line) {
					if hits[pi] == nil {
						hits[pi] = &patternHit{count: 0, line: line}
					}
					hits[pi].count++
					break // strongest listed match wins per line
				}
				_ = i
			}
		}
	}
	fmt.Printf("  [i] %d commands analysed\n", totalLines)

	weakIndicatorCount := len(hits)

	for pi, h := range hits {
		pat := patterns[pi]
		if !pat.always && weakIndicatorCount < 2 {
			continue // weak indicator alone is not reported
		}
		risk := pat.risk
		if !pat.always {
			// combined-but-weak stays MEDIUM even if listed higher
			if risk == core.RiskHigh || risk == core.RiskCritical {
				risk = core.RiskMedium
			}
		}
		f := core.NewFinding(moduleName, risk,
			fmt.Sprintf("Suspicious PowerShell history: %s (%dx)", pat.desc, h.count),
			fmt.Sprintf("History contains %d command(s) matching '%s'.",
				h.count, pat.desc))
		f.Confidence = 70
		f.Details = map[string]any{
			"occurrences": h.count,
			"pattern":     pat.desc,
		}
		if cfg.IncludeSensitive {
			f.Description += " Sample: " + truncate(h.line, 200)
			f.Details["sample"] = truncate(h.line, 300)
		} else {
			f.Details["sample"] = "[redacted; rerun with --include-sensitive-evidence]"
		}
		f.MitreID = pat.mitre
		f.Remediation = "Review PowerShell history for unauthorized activity."
		findings = append(findings, f)
	}
	return findings, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
