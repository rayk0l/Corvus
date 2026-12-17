package iocupdate

// Update orchestration — port of legacy update_all_iocs.
//
// Two-phase per target file: fetch+parse every feed targeting the same
// file, then merge+write once with combined sources. Manual entries
// and comments survive; a failing feed never blocks the others.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	textTimeout = 30 * time.Second
	zipTimeout  = 120 * time.Second
	userAgent   = "Corvus-IOC-Updater/1.0"
)

type fetchFunc func(url string) ([]byte, error)

type fileResult struct {
	File    string
	Before  int
	After   int
	Added   int
	Sources string
}

type failResult struct {
	File   string
	Source string
	Error  string
}

type summary struct {
	Updated []fileResult
	Failed  []failResult
	YARA    yaraSummary
}

// rejectedIOCEntries lists values that must never be kept in a target file,
// whatever feed supplied them.
//
// For bad_domains.txt these are shared multi-tenant platform hostnames. A
// feed lists them because a malicious URL was hosted somewhere under the
// path (a Google Doc, a GitHub release, a OneDrive share), but a domain IOC
// is matched against hostnames only, e.g. in the DNS client cache. On these
// hosts the hostname alone cannot separate the malicious object from the
// everyday benign use of the same service, so the entry produces findings
// on nearly every host and carries no evidence.
//
// Matching is exact on purpose. Tenant-scoped names under the same provider
// (bucket.s3.amazonaws.com, name.cloudapp.azure.com,
// account.blob.core.windows.net, dXXXX.cloudfront.net) identify a single
// customer resource and remain valid IOCs, so no suffix rule is applied.
// The list is curated, not a top-sites import: popular sites do get
// compromised, and a popularity cut would silently drop real indicators.
var rejectedIOCEntries = map[string]map[string]bool{
	"bad_domains.txt": {
		// Google
		"google.com":                     true,
		"www.google.com":                 true,
		"docs.google.com":                true,
		"drive.google.com":               true,
		"sites.google.com":               true,
		"storage.googleapis.com":         true,
		"firebasestorage.googleapis.com": true,
		// Microsoft
		"microsoft.com":             true,
		"www.microsoft.com":         true,
		"login.microsoftonline.com": true,
		"onedrive.live.com":         true,
		"1drv.ms":                   true,
		// GitHub
		"github.com":                           true,
		"codeload.github.com":                  true,
		"raw.githubusercontent.com":            true,
		"gist.githubusercontent.com":           true,
		"media.githubusercontent.com":          true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
		// File and paste sharing front doors
		"dropbox.com":               true,
		"www.dropbox.com":           true,
		"dl.dropboxusercontent.com": true,
		"pastebin.com":              true,
		"cdn.discordapp.com":        true,
		"api.telegram.org":          true,
	},
}

func sanitizeIOCEntries(target string, entries map[string]bool) map[string]bool {
	rejected := rejectedIOCEntries[target]
	if len(rejected) == 0 {
		return entries
	}
	clean := make(map[string]bool, len(entries))
	for entry := range entries {
		if !rejected[strings.ToLower(strings.TrimSpace(entry))] {
			clean[entry] = true
		}
	}
	return clean
}

func tpPath(sigpack, name string) string {
	return filepath.Join(sigpack, "tp", filepath.FromSlash(name))
}

func updateAllWith(sigpackDir string, fetch fetchFunc) summary {
	sum := summary{}

	// group text feeds by target file
	groups := map[string][]textFeed{}
	var order []string
	for _, f := range textFeeds {
		if _, seen := groups[f.Target]; !seen {
			order = append(order, f.Target)
		}
		groups[f.Target] = append(groups[f.Target], f)
	}

	for _, target := range order {
		feeds := groups[target]
		path := tpPath(sigpackDir, target)
		rawExisting := readExistingEntries(path)
		existing := sanitizeIOCEntries(target, rawExisting)
		sanitizedExisting := len(existing) != len(rawExisting)
		before := len(existing)
		manual := readManualComments(path)

		accumulated := map[string]bool{}
		var okSources []string
		iocType := feeds[0].IocType

		for _, f := range feeds {
			raw, err := fetch(f.URL)
			if err != nil {
				fmt.Printf("  [!] %s: %v\n", f.Name, err)
				sum.Failed = append(sum.Failed,
					failResult{target, f.Name, "network error or timeout"})
				continue
			}
			entries := sanitizeIOCEntries(target, f.Parse(string(raw)))
			if len(entries) == 0 {
				fmt.Printf("  [!] %s: empty feed (0 entries parsed)\n", f.Name)
				sum.Failed = append(sum.Failed,
					failResult{target, f.Name, "empty feed — 0 entries parsed"})
				continue
			}
			fmt.Printf("  [i] %s: %d entries fetched\n", f.Name, len(entries))
			accumulated = union(accumulated, entries)
			okSources = append(okSources, f.Name)
		}

		if len(accumulated) == 0 && before == 0 && !sanitizedExisting {
			continue
		}
		merged := union(existing, accumulated)
		writeIOCFile(path, merged, iocType,
			strings.Join(okSources, " + ")+" + manual", manual)

		res := fileResult{
			File:    filepath.ToSlash(filepath.Join("tp", target)),
			Before:  before,
			After:   len(merged),
			Added:   len(merged) - before,
			Sources: strings.Join(okSources, " + "),
		}
		fmt.Printf("  [+] %-20s: %d → %d entries (+%d new)\n",
			target, res.Before, res.After, res.Added)
		sum.Updated = append(sum.Updated, res)
	}

	runAPIFeeds(sigpackDir, fetch, &sum)

	// JSON feeds (CISA KEV → CVE database)
	for _, jf := range jsonFeeds {
		raw, err := fetch(jf.URL)
		if err != nil {
			fmt.Printf("  [!] %s: %v\n", jf.Name, err)
			sum.Failed = append(sum.Failed,
				failResult{jf.Target, jf.Name, "network error or timeout"})
			continue
		}
		before, after, err := mergeKEV(raw, tpPath(sigpackDir, jf.Target))
		if err != nil {
			fmt.Printf("  [!] %s: %v\n", jf.Name, err)
			sum.Failed = append(sum.Failed, failResult{jf.Target, jf.Name, err.Error()})
			continue
		}
		res := fileResult{
			File:    filepath.ToSlash(filepath.Join("tp", jf.Target)),
			Before:  before,
			After:   after,
			Added:   after - before,
			Sources: jf.Name,
		}
		fmt.Printf("  [+] %-20s: %d → %d CVEs (+%d new)\n",
			jf.Target, res.Before, res.After, res.Added)
		sum.Updated = append(sum.Updated, res)
	}

	sum.YARA = updateYaraWith(sigpackDir, fetch)
	return sum
}

// iocTypeFor is the metadata-header label for an API feed target file,
// matching the textFeed IocType strings for the same files.
func iocTypeFor(target string) string {
	switch target {
	case "bad_ips.txt":
		return "Malicious IPs"
	case "bad_domains.txt":
		return "Malicious Domains"
	case "bad_hashes.txt":
		return "Malicious Hashes (SHA256)"
	default:
		return "Malicious IOCs"
	}
}

// runAPIFeeds runs the env-key-gated API feeds (ThreatFox/Pulsedive).
// An empty key skips the feed with a notice and zero network calls.
// Each non-empty target set is merged into its file with the existing
// helpers; re-reading the file before the union keeps this idempotent
// even when a text-feed group already wrote the same file this run.
func runAPIFeeds(sigpackDir string, fetch fetchFunc, sum *summary) {
	gated := []struct {
		feed apiFeed
		key  string
	}{
		{threatfoxFeed, os.Getenv(envThreatFoxKey)},
		{pulsediveFeed, os.Getenv(envPulsediveKey)},
	}
	for _, g := range gated {
		if g.key == "" {
			fmt.Printf("  [i] %s skipped: no API key\n", g.feed.Name)
			continue
		}
		fmt.Printf("  [*] API source: %s\n", g.feed.Name)
		feedURL, err := g.feed.Build(g.key)
		if err != nil {
			sum.Failed = append(sum.Failed, failResult{g.feed.Targets[0], g.feed.Name, err.Error()})
			continue
		}
		raw, err := fetch(feedURL)
		if err != nil {
			fmt.Printf("  [!] %s: %v\n", g.feed.Name, err)
			sum.Failed = append(sum.Failed,
				failResult{g.feed.Targets[0], g.feed.Name, "network error or timeout"})
			continue
		}
		sets, err := g.feed.Parse(raw)
		if err != nil {
			fmt.Printf("  [!] %s: %v\n", g.feed.Name, err)
			sum.Failed = append(sum.Failed, failResult{g.feed.Targets[0], g.feed.Name, err.Error()})
			continue
		}
		total := 0
		for _, entries := range sets {
			total += len(entries)
		}
		if total == 0 {
			fmt.Printf("  [!] %s: empty feed (0 entries parsed)\n", g.feed.Name)
			sum.Failed = append(sum.Failed,
				failResult{g.feed.Targets[0], g.feed.Name, "empty feed — 0 entries parsed"})
			continue
		}
		fmt.Printf("  [i] %s: %d entries fetched\n", g.feed.Name, total)
		for _, target := range g.feed.Targets {
			entries := sanitizeIOCEntries(target, sets[target])
			if len(entries) == 0 {
				continue
			}
			path := tpPath(sigpackDir, target)
			existing := sanitizeIOCEntries(target, readExistingEntries(path)) // may already contain text-group output from this run
			before := len(existing)
			manual := readManualComments(path)
			merged := union(existing, entries)
			writeIOCFile(path, merged, iocTypeFor(target),
				g.feed.Name+" + manual", manual)

			res := fileResult{
				File:    filepath.ToSlash(filepath.Join("tp", target)),
				Before:  before,
				After:   len(merged),
				Added:   len(merged) - before,
				Sources: g.feed.Name,
			}
			fmt.Printf("  [+] %-20s: %d → %d entries (+%d new)\n",
				target, res.Before, res.After, res.Added)
			sum.Updated = append(sum.Updated, res)
		}
	}
}

// UpdateAll fetches every configured feed into sigpack/tp using the
// network and returns a summary for CLI display. API-key feed URLs get
// the longer zip timeout; everything else keeps the text timeout.
func UpdateAll(sigpackDir string) summary {
	text := httpFetch(textTimeout)
	long := httpFetch(zipTimeout)
	return updateAllWith(sigpackDir, func(u string) ([]byte, error) {
		if isAPIFeedURL(u) {
			return long(u)
		}
		return text(u)
	})
}

// updateYaraWith downloads community rule packs (opt-in at scan time
// via --enable-community-yara; download itself is part of --update-iocs).
func updateYaraWith(sigpackDir string, fetch fetchFunc) yaraSummary {
	yaraRoot := filepath.Join(sigpackDir, "tp", "yara")
	sum := yaraSummary{}
	for _, feed := range yaraFeeds {
		fmt.Printf("  [*] YARA source: %s\n", feed.Name)
		data, err := fetch(feed.URL)
		if err != nil {
			fmt.Printf("  [!] %s download failed: %v\n", feed.Name, err)
			continue
		}
		prev, got := extractYaraFromZip(data, feed, yaraRoot)
		sum.RulesDownloaded += got
		sum.FeedsProcessed++
		writeYaraMetadata(yaraRoot, feed, got, prev)
	}
	return sum
}
