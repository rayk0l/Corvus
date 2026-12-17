// Package browser analyses installed browser extensions for risky
// permissions and IDs on an embedded indicator list. Supports Chromium-family data
// dirs (Chrome, Edge, Brave, Opera).
package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// indicatorExtensionIDs is an embedded list with no recorded source or date.
// Until its provenance is documented, a match is reported as an ANOMALY that
// does not affect the verdict, not as a confirmed indicator. Move it to a
// sigpack list with per-entry provenance before raising the class again.
var indicatorExtensionIDs = map[string]bool{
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

func browserRootsFor(cfg *core.Config) [][2]string {
	if runtime.GOOS != "windows" || cfg == nil || len(cfg.UserProfiles) == 0 {
		return browserRoots()
	}
	var roots [][2]string
	for _, profile := range cfg.UserProfiles {
		if !profile.Accessible || profile.Path == "" {
			continue
		}
		local := filepath.Join(profile.Path, "AppData", "Local")
		roaming := filepath.Join(profile.Path, "AppData", "Roaming")
		roots = append(roots,
			[2]string{"Chrome", filepath.Join(local, `Google\Chrome\User Data`)},
			[2]string{"Edge", filepath.Join(local, `Microsoft\Edge\User Data`)},
			[2]string{"Brave", filepath.Join(local, `BraveSoftware\Brave-Browser\User Data`)},
			[2]string{"Opera", filepath.Join(roaming, `Opera Software\Opera Stable`)})
	}
	return roots
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d-byte read limit", path, limit)
	}
	return data, nil
}

// profileDirs finds Default + Profile* directories under a User Data root.
func profileDirs(root string) []string {
	dirs, _ := profileDirsChecked(root)
	return dirs
}

func profileDirsChecked(root string) ([]string, error) {
	var out []string
	if st, err := os.Stat(filepath.Join(root, "Extensions")); err == nil && st.IsDir() {
		out = append(out, root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err
	}
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		if e.IsDir() && (n == "default" || strings.HasPrefix(n, "profile ")) {
			out = append(out, filepath.Join(root, e.Name()))
		}
	}
	return out, nil
}

type manifest struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	UpdateURL   string   `json:"update_url"`
	Permissions []string `json:"permissions"`
	Optional    []string `json:"optional_permissions"`
	HostPerms   []string `json:"host_permissions"`
}

type browserPreferences struct {
	Extensions struct {
		Settings map[string]struct {
			FromWebstore bool `json:"from_webstore"`
			Location     int  `json:"location"`
		} `json:"settings"`
	} `json:"extensions"`
}

type extensionProvenance string

const (
	provenanceStore      extensionProvenance = "store"
	provenanceUnpacked   extensionProvenance = "unpacked"
	provenanceEnterprise extensionProvenance = "enterprise_policy"
	provenanceUnknown    extensionProvenance = "unknown"
)

func extensionProvenanceByID(profile string) map[string]extensionProvenance {
	ids, _ := extensionProvenanceChecked(profile)
	return ids
}

func extensionProvenanceChecked(profile string) (map[string]extensionProvenance, error) {
	ids := map[string]extensionProvenance{}
	var failures []error
	// Chromium's protected state is authoritative when both files describe an ID.
	for _, name := range []string{"Preferences", "Secure Preferences"} {
		path := filepath.Join(profile, name)
		data, err := readBounded(path, 16*1024*1024)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, err)
			}
			continue
		}
		var preferences browserPreferences
		if err := json.Unmarshal(data, &preferences); err != nil {
			failures = append(failures, fmt.Errorf("parse %s: %w", path, err))
			continue
		}
		for id, setting := range preferences.Extensions.Settings {
			switch {
			case setting.Location == 7 || setting.Location == 9:
				ids[id] = provenanceEnterprise
			case setting.Location == 4:
				ids[id] = provenanceUnpacked
			case setting.FromWebstore:
				ids[id] = provenanceStore
			default:
				ids[id] = provenanceUnknown
			}
		}
	}
	return ids, errors.Join(failures...)
}

// analyseExtension applies the legacy decision table to one extension.
func analyseExtension(browserName, extID, extPath string, provenance extensionProvenance, m manifest) []core.Finding {
	name := m.Name
	if indicatorExtensionIDs[extID] {
		if name == "" || strings.HasPrefix(name, "__MSG_") {
			name = extID
		}
		f := core.NewFinding(moduleName, core.RiskHigh,
			fmt.Sprintf("Extension ID matched embedded indicator list: %s", name),
			fmt.Sprintf("Installed extension '%s' has ID %s, which is on Corvus's embedded extension indicator list. "+
				"The list has no recorded source, so the match identifies the extension for review but does not establish that it is harmful.", name, extID))
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 60
		f.Details = map[string]any{
			"extension_id": extID, "browser": browserName, "path": extPath,
			"install_provenance": string(provenance), "indicator_list": "embedded (source not recorded)"}
		f.MitreID = "T1176"
		f.Remediation = "Preserve extension metadata, verify the local indicator source and extension identity, then follow approved response procedures."
		return []core.Finding{f}
	}
	if name == "" || strings.HasPrefix(name, "__MSG_") {
		return nil
	}
	switch name {
	case "Chrome PDF Viewer", "Chrome Web Store":
		return nil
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

	storeInstalled := provenance == provenanceStore
	nonStore := !storeInstalled

	if len(risky) >= 3 || (nonStore && len(risky) >= 2) {
		risk := core.RiskMedium
		if len(risky) >= 3 && provenance == provenanceUnpacked {
			risk = core.RiskHigh
		}
		title := fmt.Sprintf("Extension with risky permissions and unverified install provenance: %s", name)
		switch provenance {
		case provenanceStore:
			title = fmt.Sprintf("Extension with risky permissions: %s", name)
		case provenanceUnpacked:
			title = fmt.Sprintf("Sideloaded extension with risky permissions: %s", name)
		case provenanceEnterprise:
			title = fmt.Sprintf("Policy-installed extension with risky permissions: %s", name)
		}
		f := core.NewFinding(moduleName, risk, title,
			fmt.Sprintf("'%s' v%s requests %d high-risk permission(s): %s.",
				name, m.Version, len(risky), truncate(strings.Join(risky, ", "), 200)))
		f.EvidenceClass = core.EvidenceContext
		f.Confidence = 60
		if provenance == provenanceUnknown {
			f.Confidence = 50
		}
		if provenance == provenanceUnpacked {
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 70
		}
		f.Details = map[string]any{
			"extension_id": extID, "name": name, "version": m.Version,
			"browser": browserName, "path": extPath,
			"install_provenance": string(provenance),
			"risky_permissions":  risky[:min(len(risky), 8)],
		}
		if provenance == provenanceUnpacked {
			f.MitreID = "T1176"
		}
		f.Remediation = "Verify the extension's installation source, policy owner, requested permissions, and business need before response action."
		return []core.Finding{f}
	}
	return nil
}

// collectFromDir scans <extdir>/<id>/<ver>/manifest.json layouts.
func collectFromDir(ctx context.Context, findings *[]core.Finding, browserName, extBase string, provenance map[string]extensionProvenance) error {
	ids, err := os.ReadDir(extBase)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var failures []error
	for _, id := range ids {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if !id.IsDir() {
			continue
		}
		idDir := filepath.Join(extBase, id.Name())
		vers, err := os.ReadDir(idDir)
		if err != nil {
			failures = append(failures, err)
			continue
		}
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
		data, err := readBounded(filepath.Join(best, "manifest.json"), 1024*1024)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		var m manifest
		if err := json.Unmarshal(data, &m); err != nil {
			failures = append(failures, err)
			continue
		}
		installProvenance := provenance[id.Name()]
		if installProvenance == "" {
			installProvenance = provenanceUnknown
		}
		*findings = append(*findings,
			analyseExtension(browserName, id.Name(), best, installProvenance, m)...)
	}
	return errors.Join(failures...)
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
	var failures []error
	for _, br := range browserRootsFor(cfg) {
		profiles, err := profileDirsChecked(br[1])
		if err != nil {
			failures = append(failures, fmt.Errorf("%s browser root: %w", br[0], err))
			continue
		}
		for _, prof := range profiles {
			provenance, provenanceErr := extensionProvenanceChecked(prof)
			if provenanceErr != nil {
				failures = append(failures, provenanceErr)
			}
			if err := collectFromDir(ctx, &findings, br[0],
				filepath.Join(prof, "Extensions"), provenance); err != nil {
				failures = append(failures, err)
			}
			total++
		}
	}
	fmt.Printf("  [i] %d browser profile(s) scanned\n", total)
	return findings, errors.Join(failures...)
}
