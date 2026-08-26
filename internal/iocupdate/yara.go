package iocupdate

// Community YARA rule ingestion — port of legacy _fetch_zip /
// _extract_yara_from_zip. Downloads a source archive, filters rules
// per-feed (include/exclude prefixes + excluded files), and wipes +
// recreates the target directory so updates are idempotent.
//
// Rules land under sigpack/tp/yara/community/<vendor>/ which the scan
// engine skips unless --enable-community-yara is set.

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// yaraFeed describes one community rule source.
type yaraFeed struct {
	Name            string
	URL             string
	SourceSubdir    string          // prefix inside the archive
	TargetSubdir    string          // relative to the yara rules root
	IncludePrefixes []string        // empty = accept all .yar
	ExcludeFiles    map[string]bool // exact filenames to drop
	ExcludePrefixes []string        // filename prefixes to drop
}

// yaraFeeds mirrors legacy YARA_FEEDS. The Neo23x0 exclusions are the
// FP-prone / THOR-specific files identified in legacy Sprint 7.
var yaraFeeds = []yaraFeed{
	{
		Name:            "Neo23x0 signature-base",
		URL:             "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip",
		SourceSubdir:    "signature-base-master/yara",
		TargetSubdir:    "community/neo23x0",
		IncludePrefixes: []string{"apt_", "crime_"},
		ExcludeFiles: map[string]bool{
			"thor_inverse_matches.yar":   true,
			"generic_anomalies.yar":      true,
			"general_cloaking.yar":       true,
			"yara_mixed_ext_vars.yar":    true,
			"gen_webshells_ext_vars.yar": true,
		},
		ExcludePrefixes: []string{"thor-", "thor_"},
	},
	{
		Name:         "Elastic protections-artifacts",
		URL:          "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip",
		SourceSubdir: "protections-artifacts-main/yara/rules",
		TargetSubdir: "community/elastic",
	},
	{
		Name:         "ReversingLabs YARA",
		URL:          "https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip",
		SourceSubdir: "reversinglabs-yara-rules-develop/yara",
		TargetSubdir: "community/reversinglabs",
	},
}

func acceptedYaraFile(name string, feed yaraFeed) bool {
	for _, p := range feed.ExcludePrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	if feed.ExcludeFiles[name] {
		return false
	}
	if len(feed.IncludePrefixes) > 0 {
		ok := false
		for _, p := range feed.IncludePrefixes {
			if strings.HasPrefix(name, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// extractYaraFromZip applies feed filters and writes accepted rules
// into <yaraDir>/<feed.TargetSubdir>, wiping that dir first.
// Returns (previousCount, newCount) of .yar files.
func extractYaraFromZip(zipBytes []byte, feed yaraFeed, yaraDir string) (int, int) {
	targetDir := filepath.Join(yaraDir, filepath.FromSlash(feed.TargetSubdir))

	prev := 0
	if entries, err := os.ReadDir(targetDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yar") ||
				strings.HasSuffix(e.Name(), ".yara")) {
				prev++
			}
		}
		if err := os.RemoveAll(targetDir); err != nil {
			fmt.Printf("  [!] wipe %s failed: %v\n", targetDir, err)
			return prev, 0
		}
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return prev, 0
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		fmt.Printf("  [!] bad zip from %s: %v\n", feed.Name, err)
		return prev, 0
	}

	prefix := feed.SourceSubdir + "/"
	n := 0
	skipped := 0
	var seen int64 // running decompressed total for this archive
	for _, zf := range zr.File {
		if !strings.HasPrefix(zf.Name, prefix) {
			continue
		}
		if !strings.HasSuffix(zf.Name, ".yar") && !strings.HasSuffix(zf.Name, ".yara") {
			continue
		}
		base := filepath.Base(zf.Name)
		if base == "" || base == "." || base == "/" {
			continue
		}
		if !acceptedYaraFile(base, feed) {
			skipped++
			continue
		}
		data, err := safeReadZipEntry(zf, &seen)
		if err != nil {
			if errors.Is(err, errZipTotalCap) {
				fmt.Printf("  [!] %s: %v — skipping remaining entries\n", feed.Name, err)
				break
			}
			fmt.Printf("  [!] %s: skipping %s: %v\n", feed.Name, zf.Name, err)
			skipped++
			continue
		}
		out := filepath.Join(targetDir, base)
		if err := os.WriteFile(out, data, 0o644); err != nil {
			skipped++
			continue
		}
		n++
	}
	fmt.Printf("  [+] %s: extracted %d rules (%d filtered out)\n", feed.Name, n, skipped)
	return prev, n
}
