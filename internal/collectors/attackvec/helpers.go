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
	"strings"
)

const moduleName = "attack_vector_scanner"

const (
	maxDepth = 6
	maxRead  = 64 * 1024
)

// lolbinTokens searched inside .lnk payloads (case-insensitive).
var lolbinTokens = []string{
	"powershell", "cmd.exe", "mshta", "certutil", "regsvr32",
	"bitsadmin", "rundll32", "wscript", "cscript",
}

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

func isStagingPath(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	return strings.Contains(l, "/temp/") || strings.Contains(l, "/tmp/") ||
		strings.Contains(l, "/appdata/")
}

// lnkSuspicious scans raw .lnk bytes for LOLBin command references.
func lnkSuspicious(data []byte) (string, bool) {
	l := strings.ToLower(string(data))
	for _, tok := range lolbinTokens {
		if strings.Contains(l, tok) {
			return tok, true
		}
	}
	return "", false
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
