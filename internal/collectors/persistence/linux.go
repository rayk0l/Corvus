//go:build linux

package persistence

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

// cronDirs holds standard cron spool/config locations.
var linuxScanFiles = []string{
	"/etc/rc.local",
}

func homeDir() string { return os.Getenv("HOME") }

// platformEntries collects Linux autostart sources: user crontabs,
// /etc/cron.d snippets, rc.local and systemd user units.
func platformEntries(_ *core.Config) ([]rawEntry, error) {
	var entries []rawEntry
	var files []string

	if home := homeDir(); home != "" {
		files = append(files,
			filepath.Join(home, ".bashrc"),
			filepath.Join(home, ".profile"),
		)
	}
	for _, p := range linuxScanFiles {
		files = append(files, p)
	}

	cronRoots := []string{"/etc/cron.d", "/var/spool/cron/crontabs", "/etc/cron.daily"}
	for _, root := range cronRoots {
		items, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, it := range items {
			if !it.IsDir() {
				files = append(files, filepath.Join(root, it.Name()))
			}
		}
	}

	// systemd user units
	if home := homeDir(); home != "" {
		unitDir := filepath.Join(home, ".config/systemd/user")
		items, err := os.ReadDir(unitDir)
		if err == nil {
			for _, it := range items {
				if !it.IsDir() && strings.HasSuffix(it.Name(), ".service") {
					files = append(files, filepath.Join(unitDir, it.Name()))
				}
			}
		}
	}

	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || len(data) > 256*1024 {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for i, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			entries = append(entries, rawEntry{
				source: f,
				name:   fmt.Sprintf("line %d", i+1),
				value:  line,
			})
		}
	}
	return entries, nil
}
