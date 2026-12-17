//go:build windows

// Package secconfig implements Windows hardening checks via PowerShell
// (list-args, shell=False) and registry reads. Port of legacy
// security_config_scanner.py with the same risk levels.
package secconfig

import (
	"bytes"
	"context"
	"fmt"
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

// ps runs a read-only PowerShell snippet, returning stdout lossily decoded.
func ps(ctx context.Context, script string) string {
	cmd := collectorutil.SystemCommand(ctx, `WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command", script)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	_ = cmd.Run()
	return strings.TrimSpace(buf.String())
}

// regInt reads a DWORD from HKLM (0 + ok=false when missing).
func regInt(path, name string) (uint32, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return uint32(v), err == nil
}

type check struct {
	name string
	run  func(ctx context.Context, out *[]core.Finding)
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

func firewallCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Csv -NoTypeInformation`)
	if outStr == "" {
		return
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
		return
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
}

func defenderCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `Get-MpPreference | Select-Object DisableIOAVProtection,DisableBehaviorMonitoring,DisableScriptScanning | Format-List`)
	if outStr == "" {
		return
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
			fmt.Sprintf("Microsoft Defender: %s — malware has freer reign.", m[1]),
			"T1562.001", 80))
	}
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

func uacCheck(ctx context.Context, out *[]core.Finding) {
	v, ok := regInt(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA")
	if ok && v == 0 {
		*out = append(*out, mk(core.RiskHigh, "UAC is disabled",
			"User Account Control prompts are disabled; malware elevates silently.",
			"T1548.002", 80))
	}
}

func rdpCheck(ctx context.Context, out *[]core.Finding) {
	v, ok := regInt(`SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections")
	if ok && v == 0 {
		nla, _ := regInt(`SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication")
		desc := "RDP is enabled."
		risk := core.RiskMedium
		if nla == 0 {
			risk = core.RiskHigh
			desc += " NLA (Network Level Authentication) is OFF — brute-force friendly."
		}
		*out = append(*out, mk(risk, "RDP enabled", desc, "T1021.001", 70))
	}
}

func smbv1Check(ctx context.Context, out *[]core.Finding) {
	v, ok := regInt(`SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1")
	if ok && v != 0 {
		*out = append(*out, mk(core.RiskHigh, "SMBv1 enabled",
			"SMBv1 is legacy and vulnerable (EternalBlue family). Disable it.",
			"T1210", 85))
	}
}

func guestCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `Get-LocalUser -Name Guest | Select-Object Enabled | Format-List`)
	if strings.Contains(strings.ToLower(outStr), "true") {
		*out = append(*out, mk(core.RiskMedium, "Guest account enabled",
			"The built-in Guest account is active.", "T1078", 70))
	}
}

func autorunCheck(ctx context.Context, out *[]core.Finding) {
	v, ok := regInt(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun")
	if !ok || v == 0 || v == 255 {
		return // 255 = fully disabled autorun (good); 0 = no policy
	}
	*out = append(*out, mk(core.RiskMedium, "AutoRun/AutoPlay may be enabled",
		"Removable-media AutoRun is not fully restricted.",
		"T1091", 50))
}

func bitlockerCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object VolumeStatus,ProtectionStatus | Format-List`)
	l := strings.ToLower(outStr)
	if l == "" {
		return
	}
	if strings.Contains(l, "fullydecrypted") || strings.Contains(l, "protectionstatus : off") {
		*out = append(*out, mk(core.RiskMedium, "System drive NOT encrypted",
			bitLockerDisabledDescription,
			"T1486", 65))
	}
}

func secureBootCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `Confirm-SecureBootUEFI`)
	l := strings.ToLower(outStr)
	switch {
	case strings.Contains(l, "false"):
		*out = append(*out, mk(core.RiskMedium, "Secure Boot disabled",
			"Boot-time rootkits and unsigned drivers load freely.", "T1542", 60))
	case strings.Contains(l, "true"):
		// good
	default:
		*out = append(*out, mk(core.RiskInfo, "Secure Boot status unknown",
			"Could not query Secure Boot (legacy BIOS or permissions).", "", 20))
	}
}

func lsassCheck(ctx context.Context, out *[]core.Finding) {
	v, ok := regInt(`SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL")
	if ok && v == 0 {
		*out = append(*out, mk(core.RiskHigh, "LSASS not protected (PPL off)",
			"Credential dumping tools can read LSASS memory freely.",
			"T1003.001", 75))
	}
}

func vssCheck(ctx context.Context, out *[]core.Finding) {
	outStr := ps(ctx, `vssadmin list shadows`)
	if strings.Contains(strings.ToLower(outStr), "no items found") ||
		outStr == "" {
		*out = append(*out, mk(core.RiskMedium, "No Volume Shadow Copies found",
			noShadowCopiesDescription,
			"T1490", 55))
	}
}

func vbsCheck(ctx context.Context, out *[]core.Finding) {
	guard, gOk := regInt(`SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity")
	if gOk && guard == 0 {
		*out = append(*out, mk(core.RiskInfo, "Credential Guard / VBS not enabled",
			"Virtualization-based security is off; LSASS secrets are softer targets.",
			"T1555", 30))
	}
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
	findings := make([]core.Finding, 0)
	for _, c := range checks {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		c.run(ctx, &findings)
	}
	return findings, nil
}
