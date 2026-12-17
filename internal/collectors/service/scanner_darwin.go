//go:build darwin

// macOS launchd agent/daemon audit for the service collector.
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

func launchDirs() []string {
	dirs := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents"}
	if h := os.Getenv("HOME"); h != "" {
		dirs = append(dirs, filepath.Join(h, "Library/LaunchAgents"))
	}
	return dirs
}

func shadyDarwinPath(p string) bool {
	l := strings.ToLower(p)
	for _, frag := range []string{"/tmp/", "/private/tmp", "/users/shared/"} {
		if strings.Contains(l, frag) {
			return true
		}
	}
	return false
}

func looksNetworkFetching(args []string) bool {
	l := strings.ToLower(strings.Join(args, " "))
	if strings.Contains(l, "curl") || strings.Contains(l, "wget") {
		return true
	}
	return strings.Contains(l, "http://") || strings.Contains(l, "https://")
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	audited := 0
	for _, dir := range launchDirs() {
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
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".plist") {
				continue
			}
			full := filepath.Join(dir, ent.Name())
			data, err := os.ReadFile(full)
			if err != nil || len(data) > 512*1024 {
				continue
			}
			j := ParseLaunchdPlist(string(data))
			if j.Label == "" && len(j.ProgramArgs) == 0 && j.Program == "" {
				continue // binary plist or unparsable — wave-1 skip
			}
			audited++

			cmdline := j.ProgramArgs
			if len(cmdline) == 0 && j.Program != "" {
				cmdline = []string{j.Program}
			}
			if reason := suspiciousLaunchReason(cmdline); reason != "" {
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("Suspicious launchd job: %s", labelOr(j, ent.Name())),
					fmt.Sprintf("Matches '%s'.", reason))
				f.Confidence = 75
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{
					"label": j.Label, "path": full,
					"program_args": cmdline, "pattern": reason,
				}
				f.MitreID = "T1543.001"
				f.Remediation = "Preserve the plist and referenced executable, then verify command provenance, ownership, and administrator intent."
				findings = append(findings, f)
			}

			if j.RunAtLoad && looksNetworkFetching(cmdline) {
				f := core.NewFinding(moduleName, core.RiskMedium,
					"launchd job auto-runs a command referencing network retrieval",
					fmt.Sprintf("Job %s is configured to start at load with command syntax associated with network retrieval; this does not establish that content was fetched.",
						labelOr(j, ent.Name())))
				f.Confidence = 60
				f.EvidenceClass = core.EvidenceAnomaly
				f.Details = map[string]any{
					"label": j.Label, "path": full,
					"program_args": cmdline,
				}
				f.MitreID = "T1543.001"
				findings = append(findings, f)
			}

			target := j.Program
			if target == "" && len(j.ProgramArgs) > 0 {
				target = j.ProgramArgs[0]
			}
			if target != "" && shadyDarwinPath(target) {
				f := core.NewFinding(moduleName, core.RiskMedium,
					fmt.Sprintf("launchd job runs from staging path: %s", labelOr(j, ent.Name())),
					fmt.Sprintf("Program at %s.", target))
				f.Confidence = 65
				f.Details = map[string]any{"label": j.Label, "program": target, "path": full}
				f.MitreID = "T1543.001"
				findings = append(findings, f)
			}
		}
	}
	sum := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("launchd audit complete: %d jobs", audited),
		"Audited system and user LaunchDaemons/LaunchAgents directories.")
	sum.Confidence = 100
	findings = append(findings, sum)
	return findings, nil
}

func labelOr(j LaunchdJob, fallback string) string {
	if j.Label != "" {
		return j.Label
	}
	return fallback
}
