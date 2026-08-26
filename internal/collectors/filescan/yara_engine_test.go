//go:build windows && yara

package filescan

import (
	"os"
	"path/filepath"
	"testing"
)

// The community/ subtree must stay dormant unless explicitly enabled:
// downloaded third-party packs are opt-in at scan time.
func TestYaraEngineCommunityGate(t *testing.T) {
	dir := t.TempDir()

	write := func(p, content string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "baseline.yar"),
		"rule baseline_ok { strings: $a = \"hello\" condition: $a }")
	write(filepath.Join(dir, "community", "vendor", "pack.yar"),
		"rule community_pack { strings: $a = \"hello\" condition: $a }")

	e := newYaraEngine(dir, false)
	if e == nil || e.count() != 1 {
		t.Fatalf("default gate must load only baseline (1 file), got %+v", e)
	}

	e2 := newYaraEngine(dir, true)
	if e2 == nil || e2.count() != 2 {
		t.Fatalf("enabled gate must load both files (2), got %+v", e2)
	}
}
