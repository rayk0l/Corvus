// Package browser analyses installed browser extensions for risky
// permissions and known-malicious IDs. Supports Chromium-family data
// dirs (Chrome, Edge, Brave, Opera).
package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "browser_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

var highRiskPerms = map[string][2]string{
	"tabs":               {"read all site data in tabs", "HIGH"},
	"cookies":            {"access cookies (session theft)", "HIGH"},
	"history":            {"browsing history", "MEDIUM"},
	"debugger":           {"full debugger access", "HIGH"},
	"nativeMessaging":    {"communicate with local apps", "HIGH"},
	"proxy":              {"proxy all traffic", "HIGH"},
	"webRequest":         {"intercept requests", "MEDIUM"},
	"webRequestBlocking": {"block/modify requests", "HIGH"},
	"management":         {"manage other extensions", "HIGH"},
	"clipboardRead":      {"read clipboard", "MEDIUM"},
	"<all_urls>":         {"access ALL websites", "HIGH"},
}

func isAllHostsPerm(p string) bool {
	return p == "<all_urls>" ||
		strings.HasPrefix(p, "*://*.") && strings.HasSuffix(p, "/*") ||
		p == "http://*/*" || p == "https://*/*"
}

var knownMaliciousIDs = map[string]bool{
	"nkcpopggjcjnbicmceeepmaaofdcfffd": true,
	"bhmmoommlopnapaabhjjjbolkpjkdawn": true,
}

// browserRoots returns (browser label -> User Data root) per platform.
func browserRoots() [][2]string {
	var roots [][2]string
	switch runtime.GOOS {
	case "windows":
		local := os.Getenv("LOCALAPPDATA")
		roaming := os.Getenv("APPDATA")
		if local != "" {
			j := filepath.Join
			roots = append(roots,
				[2]string{"Chrome", j(local, `Google\Chrome\User Data`)},
				[2]string{"Edge", j(local, `Microsoft\Edge\User Data`)},
				[2]string{"Brave", j(local, `BraveSoftware\Brave-Browser\User Data`)},
			)
		}
		if roaming != "" {
			roots = append(roots, [2]string{
				"Opera",
				filepath.Join(roaming, `Opera Software\Opera Stable`)})
		}
	case "darwin":
		home, _ := os.UserHomeDir()
		j := filepath.Join
		roots = append(roots,
			[2]string{"Chrome", j(home, "Library/Application Support/Google/Chrome")},
			[2]string{"Edge", j(home, "Library/Application Support/Microsoft Edge")})
	default:
		if home, err := os.UserHomeDir(); err == nil {
			roots = append(roots, [2]string{
				"Chromium",
				filepath.Join(home, ".config/chromium")})
		}
	}
	return roots
}

// profileDirs finds Default + Profile* directories under a User Data root.
func profileDirs(root string) []string {
	var out []string
	entries, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if e.IsDir() && (n == "default" || strings.HasPrefix(n, "profile ")) {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out
}

type manifest struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	UpdateURL   string   `json:"update_url"`
	Permissions []string `json:"permissions"`
	Optional    []string `json:"optional_permissions"`
	HostPerms   []string `json:"host_permissions"`
}

// analyseExtension applies the legacy decision table to one extension.
func analyseExtension(browserName, extID, extPath string, m manifest) []core.Finding {
	name := m.Name
	if name == "" || strings.HasPrefix(name, "__MSG_") {
		return nil
	}
	switch name {
	case "Chrome PDF Viewer", "Chrome Web Store":
		return nil
	}
	if knownMaliciousIDs[extID] {
		f := core.NewFinding(moduleName, core.RiskCritical,
			fmt.Sprintf("Known malicious extension: %s", name),
			fmt.Sprintf("Extension '%s' (%s) is on the malicious list.", name, extID))
		f.EvidenceClass = core.EvidenceConfirmedIndicator
		f.Confidence = 95
		f.Details = map[string]any{
			"extension_id": extID, "browser": browserName, "path": extPath}
		f.MitreID = "T1176"
		f.Remediation = "Remove immediately; check for data exfiltration."
		return []core.Finding{f}
	}

	permSet := map[string]bool{}
	for _, src := range [][]string{m.Permissions, m.Optional, m.HostPerms} {
		for _, p := range src {
			permSet[p] = true
		}
	}
	var risky []string
	worst := core.RiskInfo
	for p := range permSet {
		var desc, level string
		if h, ok := highRiskPerms[p]; ok {
			desc, level = h[0], h[1]
		} else if isAllHostsPerm(p) {
			desc, level = "access ALL websites", "HIGH"
		} else {
			continue
		}
		risky = append(risky, fmt.Sprintf("%s (%s)", p, desc))
		if level == "HIGH" && worst != core.RiskCritical {
			worst = core.RiskHigh
		} else if worst == core.RiskInfo {
			worst = core.RiskMedium
		}
	}

	sideloaded := !strings.Contains(m.UpdateURL, "clients2.google.com") &&
		!strings.Contains(m.UpdateURL, "edge.microsoft.com")

	if len(risky) >= 3 || (sideloaded && len(risky) >= 2) {
		risk := core.RiskMedium
		if len(risky) >= 3 && sideloaded {
			risk = core.RiskHigh
		}
		title := fmt.Sprintf("Sideloaded extension with risky permissions: %s", name)
		if !sideloaded {
			title = fmt.Sprintf("Extension with risky permissions: %s", name)
		}
		f := core.NewFinding(moduleName, risk, title,
			fmt.Sprintf("'%s' v%s requests %d high-risk permission(s): %s.",
				name, m.Version, len(risky), truncate(strings.Join(risky, ", "), 200)))
		f.Confidence = 70
		f.Details = map[string]any{
			"extension_id": extID, "name": name, "version": m.Version,
			"browser": browserName, "path": extPath,
			"sideloaded":        sideloaded,
			"risky_permissions": risky[:min(len(risky), 8)],
		}
		f.MitreID = "T1176"
		f.Remediation = "Review and remove the extension if not required."
		return []core.Finding{f}
	}
	return nil
}

// collectFromDir scans <extdir>/<id>/<ver>/manifest.json layouts.
func collectFromDir(ctx context.Context, findings *[]core.Finding, browserName, extBase string) {
	ids, err := os.ReadDir(extBase)
	if err != nil {
		return
	}
	for _, id := range ids {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if !id.IsDir() {
			continue
		}
		idDir := filepath.Join(extBase, id.Name())
		vers, _ := os.ReadDir(idDir)
		best := ""
		for _, v := range vers {
			if v.IsDir() {
				p := filepath.Join(idDir, v.Name())
				if best == "" || v.Name() > filepath.Base(best) {
					best = p
				}
			}
		}
		if best == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(best, "manifest.json"))
		if err != nil {
			continue
		}
		var m manifest
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		*findings = append(*findings,
			analyseExtension(browserName, id.Name(), best, m)...)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	total := 0
	for _, br := range browserRoots() {
		for _, prof := range profileDirs(br[1]) {
			collectFromDir(ctx, &findings, br[0],
				filepath.Join(prof, "Extensions"))
			total++
		}
	}
	fmt.Printf("  [i] %d browser profile(s) scanned\n", total)
	return findings, nil
}
