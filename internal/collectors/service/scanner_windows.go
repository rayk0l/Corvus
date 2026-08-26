//go:build windows

// Package service implements Windows service analysis: suspicious
// ImagePath commands, user-writable binary locations and signature
// verification. Port of legacy service_scanner.py.
package service

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "service_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

var suspiciousCmdPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)-enc\s+[A-Za-z0-9+/=]{10,}`), "Encoded PowerShell command"},
	{regexp.MustCompile(`(?i)frombase64string`), "Base64 decoding"},
	{regexp.MustCompile(`(?i)\bIEX\b.*\bdownload`), "IEX with download"},
	{regexp.MustCompile(`(?i)downloadstring`), "DownloadString"},
	{regexp.MustCompile(`(?i)bitsadmin\s+/transfer`), "BitsAdmin transfer"},
	{regexp.MustCompile(`(?i)certutil\s+-urlcache`), "Certutil URL download"},
	{regexp.MustCompile(`(?i)mshta\s+http`), "MSHTA remote execution"},
	{regexp.MustCompile(`(?i)regsvr32\s+/s\s+/n\s+/u`), "Regsvr32 bypass"},
}

var knownSafeNames = []string{
	"windows update", "windows defender", "windows search", "windows audio",
	"windows time", "windows event log", "windows firewall", "windows installer",
	"print spooler", "dns client", "dhcp client", "network connections",
	"task scheduler", "security center", "server", "workstation",
	"remote desktop", "remote procedure call", "plug and play",
	"cryptographic services", "background intelligent transfer",
	"application information", "com+ event system", "system events broker",
	"diagnostic", "superfetch", "sysmain", "wmi performance adapter",
	"defender", "antivirus", "mdcoresvc", "defender core", "security health",
	"mcafee", "norton", "symantec", "kaspersky", "sophos", "trend micro",
	"eset", "avast", "avg", "malwarebytes", "crowdstrike", "carbon black",
	"sentinelone", "cylance", "cortex", "falcon", "tamper protection",
}

func safePath(p string) bool {
	l := strings.ToLower(p)
	for _, pre := range []string{
		"c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
		"c:\\programdata\\microsoft\\", "c:\\programdata\\packages\\",
	} {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	return false
}

func userWritable(p string) bool {
	l := strings.ToLower(p)
	for _, frag := range []string{"\\appdata\\", "\\temp\\", "\\tmp\\", "\\users\\"} {
		if strings.Contains(l, frag) {
			return true
		}
	}
	return false
}

func authorSafe(display string) bool {
	d := strings.ToLower(display)
	for _, s := range knownSafeNames {
		if strings.Contains(d, s) {
			return true
		}
	}
	return false
}

// extractBinaryPath pulls the quoted exe path or first token.
func extractBinaryPath(imagePath string) string {
	imagePath = strings.TrimSpace(imagePath)
	if strings.HasPrefix(imagePath, `"`) {
		if i := strings.IndexByte(imagePath[1:], '"'); i >= 0 {
			return imagePath[1 : 1+i]
		}
	}
	for _, tok := range strings.Fields(imagePath) {
		l := strings.ToLower(tok)
		if strings.HasSuffix(l, ".exe") || strings.HasSuffix(l, ".dll") ||
			strings.HasPrefix(l, "-") == false && strings.Contains(l, `\`) {
			return tok
		}
	}
	return imagePath
}

type svcRow struct {
	Name, DisplayName, PathName, StartMode, State string
}

// listServices parses `sc query type= service state= all` output via WMIC
// replacement PowerShell for structured fields.
func listServices(ctx context.Context) []svcRow {
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command",
		`Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,State | ConvertTo-Csv -NoTypeInformation`)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	rows := strings.Split(strings.TrimSpace(string(out)), "\n")
	var services []svcRow
	parseCSVLine := func(line string) []string {
		return strings.Split(strings.TrimRight(line, "\r"), `","`)
	}
	for i, line := range rows {
		line = strings.TrimSpace(line)
		if line == "" || i == 0 {
			continue
		}
		line = strings.TrimPrefix(line, `"`)
		f := parseCSVLine(line)
		if len(f) >= 5 {
			services = append(services, svcRow{
				Name: trimQuotes(f[0]), DisplayName: trimQuotes(f[1]),
				PathName: trimQuotes(f[2]), StartMode: trimQuotes(f[3]),
				State: trimQuotes(f[4]),
			})
		} else if len(f) > 2 {
			services = append(services, svcRow{Name: trimQuotes(f[0]),
				DisplayName: trimQuotes(f[0]), PathName: trimQuotes(f[len(f)-4])})
		}
	}
	return services
}

func trimQuotes(s string) string {
	s = strings.TrimSuffix(strings.TrimPrefix(s, `"`), `"`)
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	services := listServices(ctx)
	fmt.Printf("  [i] %d services enumerated\n", len(services))
	findings := make([]core.Finding, 0)

	for _, svc := range services {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		display := svc.DisplayName
		if display == "" {
			display = svc.Name
		}
		if svc.PathName == "" || authorSafe(display) || safePath(extractBinaryPath(svc.PathName)) {
			continue
		}
		// ---- Check 1: suspicious command patterns ----
		for _, p := range suspiciousCmdPatterns {
			if p.re.MatchString(svc.PathName) {
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("Suspicious service command: %s", display),
					fmt.Sprintf("Service command matches '%s'.", p.desc))
				f.Confidence = 80
				f.Details = map[string]any{
					"service": svc.Name, "display": display,
					"path": truncate(svc.PathName, 500), "pattern": p.desc,
					"state": svc.State, "start_mode": svc.StartMode,
				}
				f.MitreID = "T1543.003"
				f.Remediation = fmt.Sprintf("Stop/delete if unauthorized: sc stop %s; sc delete %s",
					svc.Name, svc.Name)
				findings = append(findings, f)
				break
			}
		}

		// ---- Check 2: binary in user-writable location ----
		bin := extractBinaryPath(svc.PathName)
		if !userWritable(bin) {
			continue
		}
		sig := wintrust.CheckFileSignature(bin)
		if sig.Trusted {
			continue // trusted vendor living in a weird spot — fine
		}
		risk := core.RiskMedium
		if !sig.Signed {
			risk = core.RiskHigh
		}
		f := core.NewFinding(moduleName, risk,
			fmt.Sprintf("Service from user-writable path: %s", display),
			fmt.Sprintf("Binary at %s is outside standard install dirs (%s).",
				truncate(bin, 200), map[bool]string{true: "signed", false: "UNSIGNED"}[sig.Signed]))
		f.Confidence = 65
		f.Details = map[string]any{
			"service": svc.Name, "path": truncate(bin, 300),
			"signed": sig.Signed, "state": svc.State,
		}
		f.MitreID = "T1543.003"
		f.Remediation = fmt.Sprintf("Verify the service; delete via sc delete %s if rogue.", svc.Name)
		findings = append(findings, f)
	}
	return findings, nil
}
