//go:build windows

package persistence

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPersistenceCoverageDistinguishesPartialFromFailed(t *testing.T) {
	failure := []error{errors.New("user hive unreadable")}
	if err := persistenceCoverageError(nil, 1); err != nil {
		t.Fatalf("successful source error=%v", err)
	}
	if err := persistenceCoverageError(failure, 1); !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("one source read error=%v, want partial", err)
	}
	if err := persistenceCoverageError(failure, 0); err == nil || errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("no source read error=%v, want failed", err)
	}
}

func TestOptionalStartupFolderIsNotAnAccessFailure(t *testing.T) {
	var entries []rawEntry
	var failures []error
	if collectStartup(filepath.Join(t.TempDir(), "missing"), &entries, &failures) || len(failures) != 0 {
		t.Fatalf("missing optional startup directory: entries=%v errors=%v", entries, failures)
	}
	if !collectStartup(t.TempDir(), &entries, &failures) || len(failures) != 0 {
		t.Fatalf("empty readable startup directory: entries=%v errors=%v", entries, failures)
	}
}
