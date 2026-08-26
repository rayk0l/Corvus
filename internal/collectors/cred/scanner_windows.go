//go:build windows

// Package cred implements exposed-credential detection: sensitive key
// files, cloud credential paths, Wi-Fi keys and registry-stored app
// credentials. EXISTENCE ONLY — secret values are never read/reported.
package cred

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "credential_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

type filePattern struct {
	pattern string
	desc    string
	risk    core.RiskLevel
	mitre   string
}

var sensitiveFiles = []filePattern{
	{".env", ".env file with possible secrets", core.RiskMedium, "T1552.001"},
	{"id_rsa", "SSH private key", core.RiskHigh, "T1552.004"},
	{"id_ed25519", "SSH private key", core.RiskHigh, "T1552.004"},
	{"id_ecdsa", "SSH private key", core.RiskHigh, "T1552.004"},
	{"private_key.pem", "Private key PEM", core.RiskHigh, "T1552.004"},
	{".npmrc", "npm config (may contain auth token)", core.RiskMedium, "T1552.001"},
	{".pypirc", "PyPI config (may contain auth token)", core.RiskMedium, "T1552.001"},
}

// skipDirNames keeps the sensitive-file walk shallow and out of
// dependency/vendor trees where .env-style files are ubiquitous dev
// fixtures rather than exposure.
var skipDirNames = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true,
	"dist": true, "build": true, "target": true,
	"site-packages": true, "$recycle.bin": true, "windows": true,
}

var cloudPaths = []filePattern{
	{"aws/credentials", "AWS credentials file", core.RiskCritical, "T1552.001"},
	{"gcloud/credentials.db", "GCloud credentials DB", core.RiskHigh, "T1552.001"},
	{"gcloud/application_default_credentials.json", "GCloud default creds", core.RiskHigh, "T1552.001"},
	{".azure/accessTokens.json", "Azure access tokens", core.RiskCritical, "T1552.001"},
}

// findInHome walks the user profile (depth-capped) for a filename.
func findInHome(name string, out *[]core.Finding, pat filePattern) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	const maxDepth = 4
	var walk func(p string, depth int)
	walk = func(p string, depth int) {
		if depth > maxDepth {
			return
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return
		}
		for _, e := range entries {
			full := filepath.Join(p, e.Name())
			if e.IsDir() {
				if skipDirNames[strings.ToLower(e.Name())] {
					continue
				}
				walk(full, depth+1)
				continue
			}
			// Keys inside ~/.ssh are expected infrastructure; only
			// stray copies elsewhere indicate exposure.
			if strings.HasSuffix(strings.ToLower(p), `\.ssh`) &&
				strings.HasPrefix(strings.ToLower(e.Name()), "id_") {
				continue
			}
			if strings.EqualFold(e.Name(), name) {
				f := core.NewFinding(moduleName, pat.risk,
					fmt.Sprintf("Sensitive file: %s — %s", e.Name(), pat.desc),
					fmt.Sprintf("Found at %s.", full))
				f.Confidence = 60
				f.Details = map[string]any{"path": full, "note": "existence only; contents not read"}
				f.MitreID = pat.mitre
				f.Remediation = "Move secrets to a vault; restrict file permissions."
				*out = append(*out, f)
			}
		}
	}
	walk(home, 0)
}

// scanCloudPaths checks fixed relative paths under the user profile.
func scanCloudPaths(out *[]core.Finding) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for _, cp := range cloudPaths {
		p := filepath.Join(home, cp.pattern)
		if _, err := os.Stat(p); err == nil {
			f := core.NewFinding(moduleName, cp.risk,
				fmt.Sprintf("Cloud credential file present: %s", cp.desc),
				fmt.Sprintf("Found at %s.", p))
			f.Confidence = 70
			f.Details = map[string]any{
				"path": p, "note": "existence only; contents not read"}
			f.MitreID = cp.mitre
			f.Remediation = "Protect with OS permissions; rotate if exposure suspected."
			*out = append(*out, f)
		}
	}
}

// registryCredSources: EXISTENCE checks — values are never read.
type regSource struct {
	path     string
	app      string
	desc     string
}

var registrySources = []regSource{
	{`Software\SimonTatham\PuTTY\Sessions`, "PuTTY", "saved sessions may hold host credentials"},
	{`Software\Martin Prikryl\WinSCP 2\Sessions`, "WinSCP", "stored sessions with credentials"},
	{`Software\TightVNC\Server`, "TightVNC", "stored VNC password hash"},
	{`Software\ORL\WinVNC3`, "RealVNC", "stored VNC password hash"},
}

func scanRegistry(out *[]core.Finding) {
	for _, src := range registrySources {
		k, err := registry.OpenKey(registry.CURRENT_USER, src.path,
			registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		subs, subErr := k.ReadSubKeyNames(-1)
		vals, _ := k.ReadValueNames(-1)
		k.Close()

		switch {
		case subErr == nil && len(subs) > 0:
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("%s stored sessions detected (%d)", src.app, len(subs)),
				fmt.Sprintf("%s. Session entries exist in HKCU\\%s. "+
					"Values were NOT read (privacy).", src.desc, src.path))
			f.Confidence = 55
			f.Details = map[string]any{
				"app": src.app, "count": len(subs),
				"hive": "HKCU", "path": src.path,
				"note": "existence only"}
			f.MitreID = "T1552.001"
			*out = append(*out, f)
		case len(vals) > 0 && strings.Contains(src.app, "VNC"):
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("%s password entry present", src.app),
				fmt.Sprintf("%s (HKCU\\%s). Value NOT read.", src.desc, src.path))
			f.Confidence = 50
			f.Details = map[string]any{"app": src.app, "note": "existence only"}
			f.MitreID = "T1552.001"
			*out = append(*out, f)
		}
	}
}

// scanWiFi lists saved Wi-Fi profiles (keys NOT dumped).
func scanWiFi(ctx context.Context, out *[]core.Finding) {
	outBytes, err := execOut(ctx, "netsh", "wlan", "show", "profiles")
	if err != nil {
		return
	}
	count := 0
	for _, line := range strings.Split(string(outBytes), "\n") {
		if strings.Contains(line, ":") &&
			strings.Contains(strings.ToLower(line), "all user profile") {
			count++
		}
	}
	if count == 0 {
		return
	}
	f := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("Saved Wi-Fi profiles present (%d)", count),
		fmt.Sprintf("%d wireless profiles stored. Passwords were NOT extracted "+
			"(read-only policy); `netsh wlan show profile name=X key=clear` "+
			"would reveal them to a local admin.", count))
	f.Confidence = 40
	f.Details = map[string]any{"count": count, "note": "keys not extracted"}
	f.MitreID = "T1552.001"
	*out = append(*out, f)
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	out := make([]core.Finding, 0)

	for _, pat := range sensitiveFiles {
		findInHome(pat.pattern, &out, pat)
	}
	scanCloudPaths(&out)
	scanRegistry(&out)
	scanWiFi(ctx, &out)

	return out, nil
}
