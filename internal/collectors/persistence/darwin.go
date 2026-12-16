//go:build darwin

package persistence

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

// launchDirs are the macOS autostart locations.
var launchDirs = []string{
	"/Library/LaunchDaemons",
	"/Library/LaunchAgents",
}

func homeDir() string { return os.Getenv("HOME") }

// platformEntries collects macOS LaunchAgent/Daemon plists. Full plist
// XML parsing lands later; grepping raw content catches /tmp payloads
// and download-and-execute patterns reliably enough for triage.
func platformEntries(_ *core.Config) ([]rawEntry, error) {
	var entries []rawEntry

	dirs := append([]string{}, launchDirs...)
	if home := homeDir(); home != "" {
		dirs = append(dirs, filepath.Join(home, "Library/LaunchAgents"))
	}

	for _, dir := range dirs {
		items, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, it := range items {
			if it.IsDir() || !strings.HasSuffix(it.Name(), ".plist") {
				continue
			}
			p := filepath.Join(dir, it.Name())
			data, err := os.ReadFile(p)
			if err != nil || len(data) > 256*1024 {
				continue
			}
			entries = append(entries, rawEntry{
				source: dir,
				name:   it.Name(),
				value:  string(data),
			})
		}
	}
	return entries, nil
}
