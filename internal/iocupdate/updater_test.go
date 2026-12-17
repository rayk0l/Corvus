package iocupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFetcher serves canned payloads so UpdateAll is network-free.
func fakeFetcher(responses map[string]string) fetchFunc {
	return func(url string) ([]byte, error) {
		if body, ok := responses[url]; ok {
			return []byte(body), nil
		}
		return nil, errNotFound
	}
}

var errNotFound = &testErr{"not found"}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }

func readFileString(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

func writeFileString(p, s string) error {
	return os.WriteFile(p, []byte(s), 0o644)
}

func readFileMust(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestUpdateAllTwoPhaseGrouping(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")
	dir := t.TempDir()

	// serve every configured feed; overlapping targets must merge
	responses := map[string]string{
		feodoURL:   "1.1.1.1\n2.2.2.2\n",
		sslblURL:   "2.2.2.2\n3.3.3.3\n", // dup across feeds targeting same file
		urlhausURL: "http://a.evil.com/x\n",
		kevURL:     kevSample,
		c2intelURL: "ip,port\n9.9.9.9,443\n",
		openphishU: "http://x.phish.io/a\n",
		tfoxHostU:  "0.0.0.0 z.host.evil\n",
		cacertURL:  trustedRootsFixturePEM(t), // root-CA baseline feed needs real PEM
	}
	for _, f := range textFeeds {
		if _, ok := responses[f.URL]; !ok {
			responses[f.URL] = "9.9.9.9\n"
		}
	}
	sum := updateAllWith(dir, fakeFetcher(responses))

	if len(sum.Failed) != 0 {
		t.Errorf("unexpected failures: %+v", sum.Failed)
	}

	var ips *fileResult
	for i := range sum.Updated {
		if strings.HasSuffix(sum.Updated[i].File, "bad_ips.txt") {
			ips = &sum.Updated[i]
		}
	}
	if ips == nil {
		t.Fatalf("bad_ips.txt missing from summary: %+v", sum.Updated)
	}
	if !strings.Contains(ips.Sources, "Feodo Tracker") ||
		!strings.Contains(ips.Sources, "SSL Blacklist") {
		t.Errorf("sources should list merged feeds: %q", ips.Sources)
	}
	// feodo(1.1.1.1, 2.2.2.2) + sslbl(2.2.2.2 dup, 3.3.3.3) + others dedupe to 4
	if ips.After != 4 {
		t.Errorf("expected 4 unique IPs, got %d", ips.After)
	}
}

func TestUpdateAllPreservesManualAcrossRuns(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")
	dir := t.TempDir()
	responses := map[string]string{}
	for _, f := range textFeeds {
		responses[f.URL] = "1.1.1.1\n"
	}
	for _, f := range jsonFeeds {
		responses[f.URL] = kevSample
	}
	updateAllWith(dir, fakeFetcher(responses))

	// user adds a manual entry between runs
	p := filepath.Join(dir, "tp", "bad_ips.txt")
	raw, _ := readFileString(p)
	if err := writeFileString(p, raw+"# [MANUAL] soc team\n9.9.9.9\n"); err != nil {
		t.Fatal(err)
	}

	second := map[string]string{feodoURL: "8.8.8.8\n"}
	for _, f := range textFeeds {
		if _, ok := second[f.URL]; !ok {
			second[f.URL] = "7.7.7.7\n"
		}
	}
	for _, f := range jsonFeeds {
		if _, ok := second[f.URL]; !ok {
			second[f.URL] = kevSample
		}
	}
	updateAllWith(dir, fakeFetcher(second))

	out := readFileMust(t, p)
	if !strings.Contains(out, "9.9.9.9") || !strings.Contains(out, "[MANUAL] soc team") {
		t.Errorf("manual data lost:\n%s", out)
	}
}

func TestUpdateAllRecordsFailuresAndContinues(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")
	dir := t.TempDir()
	// serve only two feeds; everything else must land in Failed while
	// the successful ones still get written
	responses := map[string]string{
		feodoURL:   "5.5.5.5\n",
		urlhausURL: "http://b.evil.com/y\n",
	}
	sum := updateAllWith(dir, fakeFetcher(responses))

	sources := map[string]bool{}
	for _, f := range sum.Failed {
		sources[f.Source] = true
	}
	if !sources["CISA KEV (Known Exploited Vulnerabilities)"] ||
		!sources["SSL Blacklist"] {
		t.Errorf("failures not recorded: %+v", sum.Failed)
	}
	var ips *fileResult
	for i := range sum.Updated {
		if strings.HasSuffix(sum.Updated[i].File, "bad_ips.txt") {
			ips = &sum.Updated[i]
		}
	}
	if ips == nil || ips.After != 1 {
		t.Errorf("successful feed must still be written: %+v", ips)
	}
}

func TestUpdateRemovesContaminatedSharedContentHost(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")
	dir := t.TempDir()
	tp := filepath.Join(dir, "tp")
	if err := os.MkdirAll(tp, 0o755); err != nil {
		t.Fatal(err)
	}
	domainsPath := filepath.Join(tp, "bad_domains.txt")
	if err := os.WriteFile(domainsPath, []byte("raw.githubusercontent.com\nmanual.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	responses := map[string]string{}
	for _, feed := range textFeeds {
		responses[feed.URL] = "9.9.9.9\n"
	}
	for _, feed := range jsonFeeds {
		responses[feed.URL] = kevSample
	}
	updateAllWith(dir, fakeFetcher(responses))

	out := readFileMust(t, domainsPath)
	if strings.Contains(out, "raw.githubusercontent.com") {
		t.Fatalf("contaminated shared host survived IOC update:\n%s", out)
	}
	if !strings.Contains(out, "manual.example") {
		t.Fatalf("unrelated manual domain was removed:\n%s", out)
	}
}

func TestUpdateSanitizesContaminatedHostWhenAllFeedsFail(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")
	dir := t.TempDir()
	tp := filepath.Join(dir, "tp")
	if err := os.MkdirAll(tp, 0o755); err != nil {
		t.Fatal(err)
	}
	domainsPath := filepath.Join(tp, "bad_domains.txt")
	if err := os.WriteFile(domainsPath, []byte("raw.githubusercontent.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	updateAllWith(dir, func(string) ([]byte, error) { return nil, fmt.Errorf("offline") })
	if out := readFileMust(t, domainsPath); strings.Contains(out, "raw.githubusercontent.com") {
		t.Fatalf("contaminated shared host survived failed update:\n%s", out)
	}
}

func TestSanitizeRejectsSharedHostsButKeepsTenantSubdomains(t *testing.T) {
	in := map[string]bool{
		"docs.google.com":                   true,
		"GitHub.com":                        true, // case-insensitive
		" onedrive.live.com ":               true, // whitespace-insensitive
		"pastebin.com":                      true,
		"evil-tenant.blob.core.windows.net": true,
		"bad-bucket.s3.amazonaws.com":       true,
		"c2.eastus.cloudapp.azure.com":      true,
		"d3abcdefgh.cloudfront.net":         true,
		"docs.google.com.attacker.example":  true, // lookalike, not the shared host
		"github.com-login.attacker.example": true,
	}
	got := sanitizeIOCEntries("bad_domains.txt", in)
	for _, rejected := range []string{"docs.google.com", "GitHub.com", " onedrive.live.com ", "pastebin.com"} {
		if got[rejected] {
			t.Errorf("shared platform host %q survived sanitization", rejected)
		}
	}
	for _, kept := range []string{
		"evil-tenant.blob.core.windows.net",
		"bad-bucket.s3.amazonaws.com",
		"c2.eastus.cloudapp.azure.com",
		"d3abcdefgh.cloudfront.net",
		"docs.google.com.attacker.example",
		"github.com-login.attacker.example",
	} {
		if !got[kept] {
			t.Errorf("tenant or lookalike indicator %q was removed; exclusion must be exact-match only", kept)
		}
	}
	if other := sanitizeIOCEntries("bad_ips.txt", map[string]bool{"github.com": true}); !other["github.com"] {
		t.Error("domain exclusions must not apply to other target files")
	}
}
