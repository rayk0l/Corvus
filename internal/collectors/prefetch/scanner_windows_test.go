//go:build windows

package prefetch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPrefetchUnavailableIsNotSuccess(t *testing.T) {
	previous := prefetchDir
	prefetchDir = filepath.Join(t.TempDir(), "missing")
	t.Cleanup(func() { prefetchDir = previous })
	result := core.Run(t.Context(), New(), &core.Config{})
	if result.Status != core.StatusFailed {
		t.Fatalf("missing Prefetch directory status=%s", result.Status)
	}
}

func TestPrefetchFilenameDoesNotClaimVerifiedExecutionTime(t *testing.T) {
	previous := prefetchDir
	prefetchDir = t.TempDir()
	t.Cleanup(func() { prefetchDir = previous })
	for _, name := range []string{"MIMIKATZ.EXE-12345678.pf", "NOTEPAD.EXE-87654321.pf"} {
		if err := os.WriteFile(filepath.Join(prefetchDir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := New().Scan(t.Context(), &core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		text := strings.ToLower(finding.Title + " " + finding.Description)
		if strings.Contains(text, "last run") || strings.Contains(text, "executed:") {
			t.Fatalf("Prefetch filename overclaimed execution: %s", text)
		}
	}
}
