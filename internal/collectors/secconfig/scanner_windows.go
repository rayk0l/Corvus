//go:build windows

// Package secconfig implements Windows hardening checks via PowerShell
// (list-args, shell=False) and registry reads. Port of legacy
// security_config_scanner.py with the same risk levels.
//
// Coverage honesty: a check whose command or registry read fails produces no
// finding. It is reported as an unavailable check, and the collector result
// becomes partial (or failed when no check could be evaluated). An absent
// observation is never turned into a posture claim.
//
// Locale independence: checks compare PowerShell object properties, enum
// names and integers, which are not localized, rather than console text of
// native tools, which is.
package secconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "security_config_scanner"

type Scanner struct{}

const (
	bitLockerDisabledDescription = "BitLocker is off for the OS drive; this may reduce resistance to offline data access."
	noShadowCopiesDescription    = "No local volume shadow copies were observed; other backup and recovery controls were not evaluated."
)

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// maxReasonLen bounds the command error text kept for an unavailable check.
const maxReasonLen = 200

// runPS runs a read-only PowerShell snippet. Errors are made terminating so
// that a failed cmdlet yields a non-zero exit instead of empty output. It is
// a variable so tests can substitute command results.
var runPS = func(ctx context.Context, script string) (string, error) {
	cmd := collectorutil.SystemCommand(ctx, `WindowsPowerShell\v1.0\powershell.exe`,
		"-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if reason := firstLine(stderr.String()); reason != "" {
			return "", fmt.Errorf("%w: %s", err, reason)
		}
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func ps(ctx context.Context, script string) (string, error) { return runPS(ctx, script) }

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > maxReasonLen {
		s = s[:maxReasonLen]
	}
	return strings.TrimSpace(s)
}

// regInt reads a DWORD from HKLM. A missing key or value is not an error
// (ok=false: the setting is not configured); any other failure is.
func regInt(path, name string) (uint32, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf(`read HKLM\%s: %w`, path, err)
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf(`read HKLM\%s\%s: %w`, path, name, err)
	}
	return uint32(v), true, nil
}

// withRegistryValue records the registry value a posture finding was read
// from: key, value name and the observed DWORD.
func withRegistryValue(f core.Finding, path, name string, value uint32) core.Finding {
	if f.Details == nil {
		f.Details = map[string]any{}
	}
	f.Details[core.LocatorRegistryKey] = `HKLM\` + path
	f.Details["value_name"] = name
	f.Details["value_data"] = value
	return f
}

type check struct {
	name string
	run  func(ctx context.Context, out *[]core.Finding) error
}

func mk(risk core.RiskLevel, title, desc, mitre string, conf int) core.Finding {
	f := core.NewFinding(moduleName, risk, title, desc)
	lowerTitle := strings.ToLower(title)
	if strings.Contains(lowerTitle, "disabled") || strings.Contains(lowerTitle, " off") ||
		strings.Contains(lowerTitle, "not protected") {
		f.Kind = "security.control_disabled"
	}
	f.Confidence = conf
	f.MitreID = mitre
	f.Remediation = "Verify the observed setting against the organization's approved hardening baseline."
	return f
}

var checks = []check{
	{"Firewall profile status", firewallCheck},
	{"Defender real-time protection", defenderCheck},
	{"UAC level", uacCheck},
	{"RDP exposure", rdpCheck},
	{"SMBv1 protocol", smbv1Check},
	{"Guest account", guestCheck},
	{"AutoRun/AutoPlay", autorunCheck},
	{"BitLocker status", bitlockerCheck},
	{"Secure Boot", secureBootCheck},
	{"LSASS protection", lsassCheck},
	{"Volume Shadow Copies", vssCheck},
	{"Credential Guard / VBS", vbsCheck},
}

var errNoOutput = errors.New("command produced no output")

func firewallCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Csv -NoTypeInformation`)
	if err != nil {
		return err
	}
	if outStr == "" {
		return errNoOutput
	}
	var disabled []string
	for _, line := range strings.Split(outStr, "\n") {
		l := strings.ToLower(line)
		for _, prof := range []string{"Domain", "Private", "Public"} {
			if strings.Contains(l, strings.ToLower(prof)) && strings.Contains(l, "false") {
				disabled = append(disabled, prof)
			}
		}
	}
	if len(disabled) == 0 {
		return nil
	}
	risk := core.RiskHigh
	if len(disabled) >= 2 || contains(disabled, "Public") {
		risk = core.RiskCritical
	}
	f := mk(risk,
		fmt.Sprintf("Firewall disabled on profile(s): %s", strings.Join(disabled, ", ")),
		"Windows Firewall is disabled for the listed network profiles.",
		"T1562.001", 85)
	f.Details = map[string]any{"disabled_profiles": disabled}
	*out = append(*out, f)
	return nil
}

func defenderCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `Get-MpPreference | Select-Object DisableIOAVProtection,DisableBehaviorMonitoring,DisableScriptScanning | Format-List`)
	if err != nil {
		return err
	}
	if outStr == "" {
		return errNoOutput
	}
	meaning := [][2]string{
		{"disableioavprotection", "IOAV Protection disabled"},
		{"disablebehaviormonitoring", "Behavior Monitoring disabled"},
		{"disablescriptscanning", "Script Scanning disabled"},
	}
	l := strings.ToLower(outStr)
	for _, m := range meaning {
		if !settingTrue(l, m[0]) {
			continue
		}
		risk := core.RiskHigh
		if strings.Contains(m[1], "Script") {
			risk = core.RiskMedium
		}
		*out = append(*out, mk(risk, m[1],
			fmt.Sprintf("Microsoft Defender: %s. This reduces endpoint protection coverage.", m[1]),
			"T1562.001", 80))
	}
	return nil
}

func settingTrue(blob, key string) bool {
	i := strings.Index(blob, key)
	if i < 0 {
		return false
	}
	line := blob[i:]
	j := strings.Index(line, "\n")
	if j >= 0 {
		line = line[:j]
	}
	return strings.Contains(strings.ToLower(line), "true")
}

const (
	uacKey     = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	rdpKey     = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	rdpNLAKey  = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	smbKey     = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	autorunKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`
	lsaKey     = `SYSTEM\CurrentControlSet\Control\Lsa`
	vbsKey     = `SYSTEM\CurrentControlSet\Control\DeviceGuard`
)

func uacCheck(ctx context.Context, out *[]core.Finding) error {
	v, ok, err := regInt(uacKey, "EnableLUA")
	if err != nil {
		return err
	}
	if ok && v == 0 {
		*out = append(*out, withRegistryValue(mk(core.RiskHigh, "UAC is disabled",
			"User Account Control is disabled (EnableLUA=0); processes can gain administrative rights without a consent prompt.",
			"T1548.002", 80), uacKey, "EnableLUA", v))
	}
	return nil
}

func rdpCheck(ctx context.Context, out *[]core.Finding) error {
	v, ok, err := regInt(rdpKey, "fDenyTSConnections")
	if err != nil {
		return err
	}
	if !ok || v != 0 {
		return nil
	}
	nla, nlaOK, err := regInt(rdpNLAKey, "UserAuthentication")
	if err != nil {
		return err
	}
	desc := "RDP is enabled."
	risk := core.RiskMedium
	switch {
	case nlaOK && nla == 0:
		risk = core.RiskHigh
		desc += " NLA (Network Level Authentication) is OFF — brute-force friendly."
	case !nlaOK:
		desc += " The NLA setting was not present in the registry, so NLA state was not observed."
	}
	f := withRegistryValue(mk(risk, "RDP enabled", desc, "T1021.001", 70), rdpKey, "fDenyTSConnections", v)
	if nlaOK {
		f.Details["nla_registry_key"] = `HKLM\` + rdpNLAKey
		f.Details["nla_value_name"] = "UserAuthentication"
		f.Details["nla_value_data"] = nla
	}
	*out = append(*out, f)
	return nil
}

func smbv1Check(ctx context.Context, out *[]core.Finding) error {
	v, ok, err := regInt(smbKey, "SMB1")
	if err != nil {
		return err
	}
	if ok && v != 0 {
		*out = append(*out, withRegistryValue(mk(core.RiskHigh, "SMBv1 enabled",
			"SMBv1 is legacy and vulnerable (EternalBlue family). Disable it.",
			"T1210", 85), smbKey, "SMB1", v))
	}
	return nil
}

// guestCheck finds the built-in Guest account by its well-known RID 501:
// the account name is localized ("Konuk" on Turkish Windows) and may be
// renamed by policy.
func guestCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `$g = Get-LocalUser | Where-Object { $_.SID.Value -match '-501$' } | Select-Object -First 1; if ($null -eq $g) { 'absent' } else { [string]$g.Enabled }`)
	if err != nil {
		return err
	}
	switch strings.ToLower(outStr) {
	case "true":
		*out = append(*out, mk(core.RiskMedium, "Guest account enabled",
			"The built-in Guest account is active.", "T1078", 70))
		return nil
	case "false", "absent":
		return nil
	default:
		return fmt.Errorf("unexpected Guest account state %q", firstLine(outStr))
	}
}

func autorunCheck(ctx context.Context, out *[]core.Finding) error {
	v, ok, err := regInt(autorunKey, "NoDriveTypeAutoRun")
	if err != nil {
		return err
	}
	if !ok || v == 0 || v == 255 {
		return nil // 255 = fully disabled autorun (good); 0 = no policy
	}
	*out = append(*out, withRegistryValue(mk(core.RiskMedium, "AutoRun/AutoPlay may be enabled",
		"Removable-media AutoRun is not fully restricted.",
		"T1091", 50), autorunKey, "NoDriveTypeAutoRun", v))
	return nil
}

func bitlockerCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `$v = Get-BitLockerVolume -MountPoint $env:SystemDrive; [string]$v.VolumeStatus + '|' + [string]$v.ProtectionStatus`)
	if err != nil {
		return err
	}
	status, protection, found := strings.Cut(strings.ToLower(outStr), "|")
	if !found || status == "" || protection == "" {
		return fmt.Errorf("unexpected BitLocker state %q", firstLine(outStr))
	}
	if status == "fullydecrypted" || protection == "off" {
		*out = append(*out, mk(core.RiskMedium, "System drive NOT encrypted",
			bitLockerDisabledDescription,
			"T1486", 65))
	}
	return nil
}

// secureBootCheck separates "this platform has no UEFI Secure Boot"
// (Confirm-SecureBootUEFI throws PlatformNotSupportedException), which is
// an observed posture fact, from any other failure such as missing
// privilege, which is an unavailable check.
func secureBootCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `try { [string](Confirm-SecureBootUEFI) } catch [System.PlatformNotSupportedException] { 'unsupported' }`)
	if err != nil {
		return err
	}
	switch strings.ToLower(outStr) {
	case "false":
		*out = append(*out, mk(core.RiskMedium, "Secure Boot disabled",
			"Boot-time rootkits and unsigned drivers load freely.", "T1542", 60))
	case "true":
		// good
	case "unsupported":
		*out = append(*out, mk(core.RiskInfo, "Secure Boot not supported on this platform",
			"The platform reported that UEFI Secure Boot is not supported (for example legacy BIOS boot).", "", 60))
	default:
		return fmt.Errorf("unexpected Secure Boot state %q", firstLine(outStr))
	}
	return nil
}

func lsassCheck(ctx context.Context, out *[]core.Finding) error {
	v, ok, err := regInt(lsaKey, "RunAsPPL")
	if err != nil {
		return err
	}
	if ok && v == 0 {
		*out = append(*out, withRegistryValue(mk(core.RiskHigh, "LSASS not protected (PPL off)",
			"Credential dumping tools can read LSASS memory freely.",
			"T1003.001", 75), lsaKey, "RunAsPPL", v))
	}
	return nil
}

// vssCheck counts Win32_ShadowCopy instances, which covers the same set as
// `vssadmin list shadows` without parsing its localized console text. Only a
// successful query returning zero produces the finding.
func vssCheck(ctx context.Context, out *[]core.Finding) error {
	outStr, err := ps(ctx, `@(Get-CimInstance -ClassName Win32_ShadowCopy).Count`)
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(strings.TrimSpace(outStr))
	if err != nil || n < 0 {
		return fmt.Errorf("unexpected shadow copy count %q", firstLine(outStr))
	}
	if n == 0 {
		*out = append(*out, mk(core.RiskMedium, "No Volume Shadow Copies found",
			noShadowCopiesDescription,
			"T1490", 55))
	}
	return nil
}

func vbsCheck(ctx context.Context, out *[]core.Finding) error {
	guard, gOk, err := regInt(vbsKey, "EnableVirtualizationBasedSecurity")
	if err != nil {
		return err
	}
	if gOk && guard == 0 {
		*out = append(*out, withRegistryValue(mk(core.RiskInfo, "Credential Guard / VBS not enabled",
			"Virtualization-based security is off; LSASS secrets are softer targets.",
			"T1555", 30), vbsKey, "EnableVirtualizationBasedSecurity", guard))
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return runChecks(ctx, checks)
}

// runChecks evaluates every check. Unavailable checks are named in the
// returned error: some unavailable -> partial coverage, all unavailable ->
// failure. The partial result is marked assessment-sufficient because these
// are POSTURE checks, which cannot influence the threat assessment; the gap
// is still visible as partial status and reduced collector coverage.
func runChecks(ctx context.Context, list []check) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	var unavailable []string
	for _, c := range list {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		var got []core.Finding
		if err := c.run(ctx, &got); err != nil {
			if ctx.Err() != nil {
				return findings, ctx.Err()
			}
			unavailable = append(unavailable, fmt.Sprintf("%s (%s)", c.name, firstLine(err.Error())))
			continue
		}
		findings = append(findings, got...)
	}
	switch {
	case len(unavailable) == 0:
		return findings, nil
	case len(unavailable) == len(list):
		return findings, fmt.Errorf("no security configuration check could be evaluated: %s",
			strings.Join(unavailable, "; "))
	default:
		return findings, core.NewPartialCoverageError(true, "%d of %d security configuration checks unavailable: %s",
			len(unavailable), len(list), strings.Join(unavailable, "; "))
	}
}
