//go:build linux

// Linux systemd unit audit for the service collector.
package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "service_scanner"

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func unitDirs() []string {
	dirs := []string{"/etc/systemd/system", "/usr/lib/systemd/system"}
	if h := os.Getenv("HOME"); h != "" {
		dirs = append(dirs, filepath.Join(h, ".config/systemd/user"))
	}
	return dirs
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	audited := 0
	for _, dir := range unitDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			select {
			case <-ctx.Done():
				return findings, ctx.Err()
			default:
			}
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".service") {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			data, err := os.ReadFile(full)
			if err != nil || len(data) > 256*1024 {
				continue
			}
			audited++
			u := ParseSystemdUnit(ent.Name(), string(data))

			for _, e := range u.Execs {
				reason := suspiciousExecReason(e.Value)
				if reason == "" {
					continue
				}
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("Suspicious systemd unit: %s", ent.Name()),
					fmt.Sprintf("%s matches '%s'.", e.Directive, reason))
				f.Confidence = 75
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{
					"unit": ent.Name(), "path": full,
					"exec": trunc(e.Value, 300), "pattern": reason,
				}
				f.MitreID = "T1543.002"
				f.Remediation = "Preserve the unit and referenced executable, then verify command provenance, ownership, and administrator intent."
				findings = append(findings, f)
			}

			if u.WorkingDir != "" && shadyPath(u.WorkingDir) {
				f := core.NewFinding(moduleName, core.RiskMedium,
					fmt.Sprintf("systemd unit runs from staging path: %s", ent.Name()),
					fmt.Sprintf("WorkingDirectory=%s.", u.WorkingDir))
				f.Confidence = 65
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{"unit": ent.Name(), "workdir": u.WorkingDir}
				f.MitreID = "T1543.002"
				findings = append(findings, f)
			}

			if fi, err := os.Stat(full); err == nil && fi.Mode().Perm()&0o002 != 0 {
				f := core.NewFinding(moduleName, core.RiskMedium,
					fmt.Sprintf("World-writable systemd unit: %s", ent.Name()),
					"Any local user can replace what this service executes.")
				f.Confidence = 90
				f.EvidenceClass = core.EvidencePosture
				f.Details = map[string]any{"unit": ent.Name(), "path": full}
				f.MitreID = "T1543.002"
				f.Remediation = "Verify ownership and deployment intent, preserve the unit metadata, and follow approved hardening procedures if the permission is unauthorized."
				findings = append(findings, f)
			}
		}
	}
	sum := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("systemd audit complete: %d unit files", audited),
		"Audited system, vendor and user unit directories.")
	sum.Confidence = 100
	findings = append(findings, sum)
	return findings, nil
}
