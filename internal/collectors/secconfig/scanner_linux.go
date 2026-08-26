//go:build linux

// Linux security posture audit: OpenSSH config + MAC status.
package secconfig

import (
	"context"
	"os"
	"path/filepath"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "security_config_scanner"

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)

	// Check 1: effective-ish sshd posture (main + drop-ins concatenated;
	// last-match-wins approximates OpenSSH first-match closely enough
	// for hardening flags).
	text := ""
	for _, p := range append([]string{"/etc/ssh/sshd_config"}, dropIns()...) {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		text += string(data) + "\n"
	}
	if text != "" {
		post := ParseSSHDConfig(text)
		emit := func(yes bool, title, desc, remediation string, risk core.RiskLevel, key string) {
			if !yes {
				return
			}
			f := core.NewFinding(moduleName, risk, title, desc)
			f.Confidence = 80
			f.MitreID = "T1110"
			f.Remediation = remediation
			f.Details = map[string]any{"setting": key}
			findings = append(findings, f)
		}
		emit(post.PermitRootLoginYes, "OpenSSH permits direct root login",
			"PermitRootLogin yes allows password brute-force against root.",
			"Set PermitRootLogin prohibit-password or no.", core.RiskMedium, "permitrootlogin")
		emit(post.PasswordAuthYes, "OpenSSH accepts password authentication",
			"PasswordAuthentication yes enables online brute-force.",
			"Prefer key-only auth: PasswordAuthentication no.", core.RiskMedium, "passwordauthentication")
		emit(post.EmptyPasswords, "OpenSSH permits empty passwords",
			"PermitEmptyPasswords yes allows accounts without passwords to log in.",
			"Set PermitEmptyPasswords no.", core.RiskHigh, "permitemptypasswords")
	}

	// Check 2: MAC status aggregate.
	selinuxEnforcing := false
	if b, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil && len(b) > 0 && b[0] == '1' {
		selinuxEnforcing = true
	}
	apparmorPresent := false
	if _, err := os.Stat("/sys/kernel/security/apparmor"); err == nil {
		apparmorPresent = true
	}
	if !selinuxEnforcing && !apparmorPresent {
		f := core.NewFinding(moduleName, core.RiskInfo,
			"No enforcing MAC (SELinux/AppArmor)",
			"Neither SELinux enforcing nor AppArmor profiles were detected.")
		f.Confidence = 60
		f.Details = map[string]any{
			"selinux_enforcing": selinuxEnforcing, "apparmor_present": apparmorPresent}
		findings = append(findings, f)
	}

	return findings, nil
}

func dropIns() []string {
	ents, err := os.ReadDir("/etc/ssh/sshd_config.d")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".conf" {
			out = append(out, filepath.Join("/etc/ssh/sshd_config.d", e.Name()))
		}
	}
	return out
}
