package iocupdate

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func buildTestZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var neoFeed = yaraFeed{
	Name:            "Neo23x0 signature-base",
	SourceSubdir:    "signature-base-master/yara",
	TargetSubdir:    "community/neo23x0",
	IncludePrefixes: []string{"apt_", "crime_"},
	ExcludeFiles: map[string]bool{
		"thor_inverse_matches.yar": true,
		"generic_anomalies.yar":    true,
	},
	ExcludePrefixes: []string{"thor-", "thor_"},
}

func TestExtractYaraFromZipFilters(t *testing.T) {
	yaraDir := t.TempDir()
	zb := buildTestZip(t, map[string]string{
		"signature-base-master/yara/apt_lazarus.yar":          "rule a { condition: true }",
		"signature-base-master/yara/crime_mirai.yar":          "rule b { condition: true }",
		"signature-base-master/yara/generic_suspicious.yar":   "rule c {}",
		"signature-base-master/yara/thor-inverse.yar":         "rule d {}",
		"signature-base-master/yara/thor_inverse_matches.yar": "rule e {}",
		"signature-base-master/yara/sub/dir/nested.yar":       "rule f {}",
		"signature-base-master/other/readme.txt":              "hi",
	})

	prev, got := extractYaraFromZip(zb, neoFeed, yaraDir)
	if prev != 0 || got != 2 {
		t.Fatalf("extracted %d (prev %d), want 2 apt_/crime_ files only", got, prev)
	}

	target := filepath.Join(yaraDir, "community", "neo23x0")
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	if !names["apt_lazarus.yar"] || !names["crime_mirai.yar"] || len(names) != 2 {
		t.Errorf("unexpected extraction set: %v", names)
	}
}

func TestExtractYaraFromZipWipesStale(t *testing.T) {
	yaraDir := t.TempDir()
	target := filepath.Join(yaraDir, "community", "neo23x0")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(target, "apt_OLD_removed_upstream.yar")
	if err := os.WriteFile(stale, []byte("rule old {}"), 0o644); err != nil {
		t.Fatal(err)
	}

	zb := buildTestZip(t, map[string]string{
		"signature-base-master/yara/apt_new.yar": "rule n {}",
	})
	prev, got := extractYaraFromZip(zb, neoFeed, yaraDir)
	if prev != 1 || got != 1 {
		t.Fatalf("counts = (%d,%d), want (1,1)", prev, got)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale rule survived wipe: %v", err)
	}
}

func TestExtractYaraAllPrefixesAcceptsAll(t *testing.T) {
	feed := yaraFeed{
		Name:            "Elastic",
		SourceSubdir:    "protections-artifacts-main/yara/rules",
		TargetSubdir:    "community/elastic",
		IncludePrefixes: nil, // accept ALL .yar
	}
	yaraDir := t.TempDir()
	zb := buildTestZip(t, map[string]string{
		"protections-artifacts-main/yara/rules/windows/trojan.x.yar": "rule a {}",
		"protections-artifacts-main/yara/rules/macos/com.amos.yar":   "rule b {}",
	})
	_, got := extractYaraFromZip(zb, feed, yaraDir)
	if got != 2 {
		t.Errorf("expected all 2 rules accepted, got %d", got)
	}
}

// ReversingLabs ships rules with the .yara extension; both extensions
// must be ingested.
func TestExtractYaraDotYaraExtension(t *testing.T) {
	feed := yaraFeed{
		Name:         "ReversingLabs",
		SourceSubdir: "reversinglabs-yara-rules-develop/yara",
		TargetSubdir: "community/reversinglabs",
	}
	yaraDir := t.TempDir()
	zb := buildTestZip(t, map[string]string{
		"reversinglabs-yara-rules-develop/yara/trojan/Win32.Trojan.X.yara": "rule a {}",
		"reversinglabs-yara-rules-develop/yara/trojan/Win32.Trojan.Y.yar":  "rule b {}",
		"reversinglabs-yara-rules-develop/README.md":                       "hi",
	})
	prev, got := extractYaraFromZip(zb, feed, yaraDir)
	if prev != 0 || got != 2 {
		t.Errorf("got (%d,%d), want (0,2) — .yara and .yar both", prev, got)
	}
}
