//go:build windows

// Package prefetch parses Windows Prefetch filenames (EXECUTABLE-HASH.pf)
// and flags known attack tools. Port of legacy prefetch_scanner.py —
// filename-based analysis, no MAM decompression required.
package prefetch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "prefetch_scanner"

var prefetchDir = defaultPrefetchDir()

func defaultPrefetchDir() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "Prefetch")
}

var nameRe = regexp.MustCompile(`^(.+)-([0-9A-Fa-f]{8})$`)

var safePrefixes = map[string]bool{
	"chrome": true, "firefox": true, "msedge": true, "explorer": true,
	"svchost": true, "csrss": true, "lsass": true, "services": true,
	"winlogon": true, "dwm": true, "taskhostw": true, "runtimebroker": true,
	"searchhost": true, "startmenuexperiencehost": true,
	"shellexperiencehost": true, "applicationframehost": true,
	"systemsettings": true, "sihost": true, "ctfmon": true,
	"conhost": true, "cmd": true, "powershell": true,
	"windowsterminal": true, "code": true, "cursor": true,
	"notepad": true, "mspaint": true, "calc": true, "devenv": true,
	"msbuild": true, "python": true, "node": true, "git": true,
	"docker": true, "java": true, "javaw": true,
	"setup": true, "install": true, "update": true, "updater": true,
	"unins": true, "msiexec": true, "dllhost": true, "wmiprvse": true,
	"taskmgr": true, "regedit": true, "mmc": true,
	"spotify": true, "discord": true, "slack": true, "teams": true,
	"zoom": true, "onedrive": true, "dropbox": true, "winget": true,
	"windowspackagemanager": true, "securityhealthservice": true,
	"msmpeng": true, "mpcmdrun": true, "backgroundtaskhost": true,
	"audiodg": true, "fontdrvhost": true, "searchindexer": true,
	"searchprotocolhost": true, "searchfilterhost": true, "spoolsv": true,
	"wuauclt": true, "trustedinstaller": true, "tiworker": true,
}

// parsePrefetchName splits EXECUTABLE-HASH.pf.
func parsePrefetchName(pf string) (exe, hash string) {
	name := pf
	if strings.HasSuffix(strings.ToLower(name), ".pf") {
		name = name[:len(name)-3]
	}
	if m := nameRe.FindStringSubmatch(name); m != nil {
		return m[1], m[2]
	}
	return name, ""
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	entries, err := os.ReadDir(prefetchDir)
	if err != nil {
		return nil, fmt.Errorf("read Prefetch directory: %w", err)
	}
	findings := make([]core.Finding, 0)
	count := 0
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
		default:
		}
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".pf") {
			continue
		}
		exe, _ := parsePrefetchName(e.Name())
		lower := strings.ToLower(exe)
		count++
		skip := false
		for pre := range safePrefixes {
			if strings.HasPrefix(lower, pre) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		hit, found := collectorutil.MatchSuspiciousTool(lower)
		if !found {
			continue
		}
		full := filepath.Join(prefetchDir, e.Name())
		fi, err := e.Info()
		var modifiedAt string
		if err == nil {
			modifiedAt = fi.ModTime().UTC().Format("2006-01-02 15:04")
		}
		f := core.NewFinding(moduleName, hit.Risk,
			fmt.Sprintf("Prefetch filename references tool: %s (%s)", exe, hit.Desc),
			fmt.Sprintf("Prefetch filename references '%s'. File modification time is not a verified last execution time.", exe))
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 60
		f.Details = map[string]any{
			"prefetch_file": full, "executable": exe,
			"description": hit.Desc, "file_modified_at_utc": modifiedAt,
		}
		f.MitreID = hit.MitreID
		f.Remediation = "Verify the Prefetch artifact and investigate the tool's provenance and surrounding activity."
		findings = append(findings, f)
	}
	fmt.Printf("  [i] %d prefetch file(s) analysed\n", count)
	return findings, nil
}
