package iocupdate

// File merge/write layer — port of legacy ioc_updater.py
// _read_existing_entries / _read_manual_comments / _write_ioc_file.
//
// Invariants:
//   - user data entries are never dropped by an update
//   - "# [MANUAL]"-style comment lines survive rewrites
//   - the auto-generated metadata header is never mistaken for content

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const headerTemplate = "" +
	"# ============================================================\n" +
	"# Corvus IOC Database\n" +
	"# Type: %s\n" +
	"# Updated: %s\n" +
	"# Sources: %s\n" +
	"# Count: %d entries\n" +
	"# ============================================================\n"

var headerPrefixes = []string{
	"# Corvus IOC Database", "# Type:", "# Updated:",
	"# Sources:", "# Count:", "# ====",
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n"), nil
}

// readExistingEntries returns the lowercased data entries of an IOC file.
func readExistingEntries(path string) map[string]bool {
	out := map[string]bool{}
	lines, err := readLines(path)
	if err != nil {
		return out
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[strings.ToLower(line)] = true
	}
	return out
}

// readManualComments extracts user-created comment lines (auto header
// excluded) so they can be re-written after a merge.
func readManualComments(path string) string {
	var kept []string
	lines, err := readLines(path)
	if err != nil {
		return ""
	}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "#") {
			continue
		}
		auto := false
		for _, p := range headerPrefixes {
			if strings.HasPrefix(line, p) {
				auto = true
				break
			}
		}
		if !auto {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

func union(a, b map[string]bool) map[string]bool {
	out := make(map[string]bool, len(a)+len(b))
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// writeIOCFile writes the metadata header, preserved manual comments,
// then sorted deduped entries. Returns the entry count.
func writeIOCFile(path string, entries map[string]bool, iocType, sources, manualBlock string) int {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0
	}

	sortedEntries := make([]string, 0, len(entries))
	for e := range entries {
		sortedEntries = append(sortedEntries, e)
	}
	sort.Strings(sortedEntries)

	var b strings.Builder
	ts := time.Now().Format("2006-01-02T15:04:05")
	b.WriteString(header(iocType, ts, sources, len(sortedEntries)))
	if strings.TrimSpace(manualBlock) != "" {
		b.WriteString("\n")
		b.WriteString(manualBlock)
		b.WriteString("\n\n")
	}
	for _, e := range sortedEntries {
		b.WriteString(e)
		b.WriteString("\n")
	}

	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return 0
	}
	return len(sortedEntries)
}

func header(iocType, ts, sources string, count int) string {
	return fmt.Sprintf(headerTemplate, iocType, ts, sources, count)
}
