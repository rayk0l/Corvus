//go:build windows

// Package service implements Windows service analysis: suspicious
// ImagePath commands, user-writable binary locations and signature
// verification. Port of legacy service_scanner.py.
package service

import (
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"github.com/rayk0l/corvus/internal/wintrust"
)

// checkServiceSignature is a seam so tests can prove a rejected binary path
// never reaches signature verification.
var checkServiceSignature = wintrust.CheckFileSignature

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
	{regexp.MustCompile(`(?i)\bIEX\b.*\bdownload`), "IEX and retrieval syntax"},
	{regexp.MustCompile(`(?i)downloadstring`), "DownloadString reference"},
	{regexp.MustCompile(`(?i)bitsadmin\s+/transfer`), "BitsAdmin transfer"},
	{regexp.MustCompile(`(?i)certutil\s+-urlcache`), "Certutil -urlcache syntax"},
	{regexp.MustCompile(`(?i)mshta\s+http`), "MSHTA URL argument"},
	{regexp.MustCompile(`(?i)regsvr32\s+/s\s+/n\s+/u`), "Regsvr32 bypass"},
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
var queryWindowsServices = func(ctx context.Context) ([]byte, error) {
	cmd := collectorutil.SystemCommand(ctx, `WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command",
		`Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,State | ConvertTo-Csv -NoTypeInformation`)
	return cmd.Output()
}

func listServices(ctx context.Context) ([]svcRow, int, error) {
	out, err := queryWindowsServices(ctx)
	if err != nil {
		return nil, 0, err
	}
	services, failures := parseServicesCSV(string(out))
	return services, failures, nil
}

func parseServicesCSV(output string) ([]svcRow, int) {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(output, "\ufeff")))
	r.FieldsPerRecord = -1
	var services []svcRow
	parseFailures := 0
	for {
		fields, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			parseFailures++
			continue
		}
		if len(fields) < 5 {
			parseFailures++
			continue
		}
		if strings.EqualFold(strings.TrimSpace(fields[0]), "Name") {
			continue
		}
		services = append(services, svcRow{
			Name: strings.TrimSpace(fields[0]), DisplayName: strings.TrimSpace(fields[1]),
			PathName: strings.TrimSpace(fields[2]), StartMode: strings.TrimSpace(fields[3]),
			State: strings.TrimSpace(fields[4]),
		})
	}
	return services, parseFailures
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	services, parseFailures, err := listServices(ctx)
	if err != nil {
		return nil, fmt.Errorf("enumerate Windows services: %w", err)
	}
	if len(services) == 0 && parseFailures == 0 {
		return nil, fmt.Errorf("enumerate Windows services: query returned no service records")
	}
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
		if svc.PathName == "" {
			continue
		}
		// Service configuration is attacker-controllable: decide whether the
		// binary path may be opened before any filesystem access.
		bin := extractBinaryPath(svc.PathName)
		pathAccess := ""
		if reason := pathguard.Reason(pathguard.Check(bin)); pathguard.Remote(reason) {
			pathAccess = reason
		}
		// ---- Check 1: suspicious command patterns ----
		for _, p := range suspiciousCmdPatterns {
			if p.re.MatchString(svc.PathName) {
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("Suspicious service command: %s", display),
					fmt.Sprintf("Service command matches '%s'.", p.desc))
				f.Confidence = 80
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{
					"service": svc.Name, "display": display,
					"binary_path": truncate(extractBinaryPath(svc.PathName), 300), "pattern": p.desc,
					"state": svc.State, "start_mode": svc.StartMode,
				}
				if pathAccess != "" {
					f.Details["binary_path_access"] = pathAccess
				}
				if cfg.IncludeSensitive {
					f.Details["command_line"] = truncate(svc.PathName, 500)
				}
				f.MitreID = "T1543.003"
				f.Remediation = "Preserve the service configuration and binary, then verify authorization, provenance, and independent execution evidence."
				findings = append(findings, f)
				break
			}
		}

		// ---- Check 2: binary in user-writable location ----
		if !userWritable(bin) {
			continue
		}
		if pathAccess != "" {
			// The path was not opened, so neither its location type nor its
			// signature is established; report only what the configuration shows.
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("Service binary path not verified locally: %s", display),
				fmt.Sprintf("Service configuration references %s. Corvus did not access it (%s), so its signature was not verified.",
					truncate(bin, 200), pathAccess))
			f.Confidence = 55
			f.EvidenceClass = core.EvidenceAnomaly
			f.Details = map[string]any{
				"service": svc.Name, "path": truncate(bin, 300),
				"binary_path_access": pathAccess, "state": svc.State,
			}
			f.MitreID = "T1543.003"
			f.Remediation = "Preserve the service configuration, then verify the referenced location, its owner, and administrator intent from a separate, controlled system."
			findings = append(findings, f)
			continue
		}
		sig := checkServiceSignature(bin)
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
		f.EvidenceClass = core.EvidenceAnomaly
		f.Details = map[string]any{
			"service": svc.Name, "path": truncate(bin, 300),
			"signed": sig.Signed, "state": svc.State,
		}
		f.MitreID = "T1543.003"
		f.Remediation = "Preserve the service configuration and binary, then verify the signer, installation source, and administrator intent."
		findings = append(findings, f)
	}
	if parseFailures > 0 {
		return findings, core.NewPartialCoverageError(false, "%d malformed or truncated service record(s)", parseFailures)
	}
	return findings, nil
}
