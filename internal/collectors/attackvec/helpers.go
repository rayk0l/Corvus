// Package attackvec detects modern initial-access artefacts in
// user-writable directories: weaponised .lnk shortcuts, mounted image
// files (.iso/.img/.vhd), compiled HTML help (.chm) and Excel add-ins
// (.xll). Cross-platform by design.
package attackvec

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "attack_vector_scanner"

const (
	maxDepth = 6
	maxRead  = 64 * 1024
)

func scanDirs() []string {
	var dirs []string
	home, err := os.UserHomeDir()
	if err != nil {
		return dirs
	}
	dirs = append(dirs,
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"))
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			dirs = append(dirs, filepath.Join(local, "Temp"))
		}
		if pub := os.Getenv("PUBLIC"); pub != "" {
			dirs = append(dirs, pub)
		}
	} else {
		dirs = append(dirs, "/tmp")
	}
	return dirs
}

func scanDirsFor(cfg *core.Config) []string {
	if runtime.GOOS != "windows" || cfg == nil || len(cfg.UserProfiles) == 0 {
		return scanDirs()
	}
	var dirs []string
	for _, profile := range cfg.UserProfiles {
		if !profile.Accessible || profile.Path == "" {
			continue
		}
		for _, sub := range []string{"Downloads", "Desktop", "Documents", `AppData\Local\Temp`} {
			dirs = append(dirs, filepath.Join(profile.Path, sub))
		}
	}
	if public := os.Getenv("PUBLIC"); public != "" {
		dirs = append(dirs, public)
	}
	return dirs
}

func isStagingPath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return strings.Contains(l, "/temp/") || strings.Contains(l, "/tmp/") ||
		strings.Contains(l, "/appdata/")
}

// lnkSuspicious requires a behavior combination rather than treating a
// legitimate command interpreter name as evidence of weaponization.
func lnkSuspicious(data []byte) (string, bool) {
	l := strings.ToLower(string(data))
	hasAny := func(tokens ...string) bool {
		for _, token := range tokens {
			if strings.Contains(l, token) {
				return true
			}
		}
		return false
	}
	if hasAny("powershell", "pwsh") &&
		hasAny("-encodedcommand", "-enc ", "frombase64string", "downloadstring", "invoke-webrequest", "http://", "https://") {
		return "PowerShell encoded or retrieval behavior", true
	}
	if strings.Contains(l, "certutil") && strings.Contains(l, "urlcache") {
		return "certutil urlcache", true
	}
	if strings.Contains(l, "bitsadmin") && strings.Contains(l, "/transfer") {
		return "bitsadmin transfer", true
	}
	if strings.Contains(l, "mshta") && hasAny("http://", "https://") {
		return "mshta URL reference", true
	}
	if strings.Contains(l, "regsvr32") && hasAny("/i:http", "scrobj.dll") {
		return "regsvr32 remote scriptlet behavior", true
	}
	return "", false
}

func diskImageFinding(paths []string) core.Finding {
	extensions := map[string]bool{}
	stagingCount := 0
	for _, path := range paths {
		extensions[strings.ToLower(filepath.Ext(path))] = true
		if isStagingPath(path) {
			stagingCount++
		}
	}
	extensionList := make([]string, 0, len(extensions))
	for extension := range extensions {
		extensionList = append(extensionList, extension)
	}
	sort.Strings(extensionList)

	risk, class, confidence := core.RiskInfo, core.EvidenceContext, 40
	if stagingCount > 0 {
		risk, class, confidence = core.RiskMedium, core.EvidenceAnomaly, 55
	}
	f := core.NewFinding(moduleName, risk,
		fmt.Sprintf("Disk image files present (%d)", len(paths)),
		fmt.Sprintf("Found %d disk image file(s) with extension(s): %s. Presence does not establish opening or code execution.", len(paths), strings.Join(extensionList, ", ")))
	f.EvidenceClass = class
	f.Confidence = confidence
	f.Details = map[string]any{
		"count": len(paths), "extensions": extensionList,
		"staging_count": stagingCount,
	}
	if len(paths) > 0 {
		f.Details["sample_paths"] = paths[:min(len(paths), 3)]
	}
	f.Remediation = "Verify that the disk images and their sources are expected; inspect contents if context warrants it."
	return f
}

// docsReason ports legacy _docs_context_reason for .chm files:
// sibling exe with same stem, or a directory rich in CHM files.
func docsReason(path string) (string, bool) {
	parent := filepath.Dir(path)
	stem := strings.ToLower(strings.TrimSuffix(filepath.Base(path), ".chm"))
	exeStems := map[string]bool{}
	chmCount := 0
	entries, err := os.ReadDir(parent)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		n := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(n, ".exe"):
			exeStems[strings.TrimSuffix(n, ".exe")] = true
		case strings.HasSuffix(n, ".chm"):
			chmCount++
		}
	}
	if exeStems[stem] {
		return fmt.Sprintf("bundled documentation (%s.exe alongside)", stem), true
	}
	if chmCount >= 3 {
		return fmt.Sprintf("documentation library (%d CHM files)", chmCount), true
	}
	return "", false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
