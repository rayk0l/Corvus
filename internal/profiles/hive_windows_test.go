//go:build windows

package profiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestOfflineHiveRejectsCorruptionWithoutLoadingSystemRegistry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "NTUSER.DAT")
	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if hive, err := OpenHive(core.UserProfile{HivePath: path}); err == nil {
		hive.Close()
		t.Fatal("corrupt hive accepted")
	}
}

func TestOfflineHiveRejectsTruncatedRegistryStructure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "NTUSER.DAT")
	data := make([]byte, 4096)
	copy(data, "regf")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if hive, err := OpenHive(core.UserProfile{HivePath: path}); err == nil {
		hive.Close()
		t.Fatal("truncated hive accepted")
	}
}

func TestOfflineHiveMissingFileIsUnavailable(t *testing.T) {
	if hive, err := OpenHive(core.UserProfile{HivePath: filepath.Join(t.TempDir(), "missing")}); err == nil {
		hive.Close()
		t.Fatal("missing hive accepted")
	}
}
