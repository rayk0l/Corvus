//go:build darwin

// macOS security posture: SIP, FileVault, Gatekeeper.
// External tools run with strict timeouts; missing tools degrade silently.
package secconfig

import (
	"bytes"
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "security_config_scanner"

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func runTool(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(c, name, args...).Output()
	if err != nil {
		return ""
	}
	return string(bytes.TrimSpace(out))
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)

	add := func(risk core.RiskLevel, title, desc, mitre string, conf int, det map[string]any) {
		f := core.NewFinding(moduleName, risk, title, desc)
		f.Confidence = conf
		f.MitreID = mitre
		f.Details = det
		findings = append(findings, f)
	}

	// Check 1: SIP disabled (T1562.001).
	if st := runTool(ctx, 10*time.Second, "csrutil", "status"); st != "" {
		if strings.Contains(strings.ToLower(st), "disabled") {
			add(core.RiskHigh, "System Integrity Protection is disabled",
				"SIP off weakens a core macOS tamper boundary.",
				"T1562.001", 90, map[string]any{"tool": "csrutil"})
		}
	}

	// Check 2: FileVault off.
	if st := runTool(ctx, 10*time.Second, "fdesetup", "status"); st != "" {
		if !strings.Contains(st, "On") {
			add(core.RiskMedium, "FileVault disk encryption is off",
				"Full-volume encryption is not active.",
				"", 85, map[string]any{"tool": "fdesetup"})
		}
	}

	// Check 3: Gatekeeper disabled.
	if st := runTool(ctx, 10*time.Second, "spctl", "--status"); st != "" {
		if strings.Contains(strings.ToLower(st), "disabled") {
			add(core.RiskMedium, "Gatekeeper assessment disabled",
				"Unsigned/unidentified apps install without warning.",
				"", 85, map[string]any{"tool": "spctl"})
		}
	}

	return findings, nil
}
