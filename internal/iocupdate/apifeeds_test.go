package iocupdate

// ThreatFox + Pulsedive API-key feeds: parser fixtures and env-key
// gating. All network-free (payloads are built in memory and fed
// through the same injectable fetchFunc the other tests use).

import (
	"path/filepath"
	"strings"
	"testing"
)

var (
	tfSHA256 = strings.Repeat("a", 64)
	pdMD5    = strings.Repeat("b", 32)
	pdSHA1   = strings.Repeat("c", 40)
)

// buildSingleFileZip wraps yara_test's multi-entry builder for the
// one-CSV-entry payloads ThreatFox serves.
func buildSingleFileZip(t *testing.T, name, content string) []byte {
	t.Helper()
	return buildTestZip(t, map[string]string{name: content})
}

const tfCSVHeader = "ioc_id,date,ioc_type,ioc_value,threat_type,fk_malware,malware_alias," +
	"malware_malpedia,confidence_level,first_seen,last_seen,reporter"

func TestParseThreatFoxZipRoutesByType(t *testing.T) {
	csv := strings.Join([]string{
		tfCSVHeader,
		`1001,2026-01-01 00:00:00,ip:port,"1.2.3.4:443",c2,9001,Emotet,emotet,100,2026-01-01,2026-01-01,jane`,
		`1002,2026-01-01 00:00:00,domain,Hostile.TF.Example,phishing,,,,,,,`,
		"1003,2026-01-01 00:00:00,md5_hash,d41d8cd98f00b204e9800998ecf8427e,loader,,,,,,,",
		"1004,2026-01-01 00:00:00,sha256_hash," + tfSHA256 + ",dropper,,,,,,,",
		"1005,2026-01-01 00:00:00,url,http://skip.example/path,malware,,,,,,,",
		"# not,a,real,row",
		"",
	}, "\n")

	sets, err := parseThreatFoxZip(buildSingleFileZip(t, "full.csv", csv))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	wantIPs := []string{"1.2.3.4"}
	if got := sets["bad_ips.txt"]; len(got) != 1 || !got["1.2.3.4"] {
		t.Errorf("bad_ips.txt = %v, want %v", got, wantIPs)
	}
	if got := sets["bad_domains.txt"]; len(got) != 1 || !got["hostile.tf.example"] {
		t.Errorf("bad_domains.txt = %v, want {hostile.tf.example} (lowercased)", got)
	}
	hashes := sets["bad_hashes.txt"]
	if !hashes["d41d8cd98f00b204e9800998ecf8427e"] || !hashes[tfSHA256] || len(hashes) != 2 {
		t.Errorf("bad_hashes.txt = %v, want md5+sha256 rows", hashes)
	}
	for target, s := range sets {
		for v := range s {
			if strings.Contains(v, "skip.example") || strings.HasPrefix(v, "#") {
				t.Errorf("%s must not contain %q (url type / comment row)", target, v)
			}
		}
	}
}

func TestParseThreatFoxZipErrors(t *testing.T) {
	if _, err := parseThreatFoxZip([]byte("this is not a zip")); err == nil {
		t.Error("bad zip payload must return an error")
	}
	if _, err := parseThreatFoxZip(buildSingleFileZip(t, "readme.txt", "no csv here")); err == nil {
		t.Error("zip without a CSV entry must return an error")
	}
}

func TestParsePulsediveJSONRoutesByType(t *testing.T) {
	payload := `{"results":[` +
		`{"indicator":"5.6.7.8","type":"ip"},` +
		`{"indicator":"999.1.2.3","type":"ip"},` +
		`{"indicator":"Evil.PD.Example","type":"domain"},` +
		`{"indicator":"` + pdMD5 + `","type":"hash"},` +
		`{"indicator":"` + pdSHA1 + `","type":"file_hash"},` +
		`{"indicator":"someone@example.com","type":"email"}]}`

	sets, err := parsePulsediveJSON([]byte(payload))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := sets["bad_ips.txt"]; len(got) != 1 || !got["5.6.7.8"] {
		t.Errorf("bad_ips.txt = %v, want {5.6.7.8} (999.1.2.3 rejected)", got)
	}
	if got := sets["bad_domains.txt"]; len(got) != 1 || !got["evil.pd.example"] {
		t.Errorf("bad_domains.txt = %v, want {evil.pd.example}", got)
	}
	hashes := sets["bad_hashes.txt"]
	if !hashes[pdMD5] || !hashes[pdSHA1] || len(hashes) != 2 {
		t.Errorf("bad_hashes.txt = %v, want hash + file_hash entries", hashes)
	}
	if len(sets["bad_ips.txt"]) != 1 {
		t.Errorf("unknown types must be skipped: %v", sets)
	}
}

func TestParsePulsediveJSONEmptyResultsOK(t *testing.T) {
	for _, payload := range []string{`{"results":[]}`, `{}`} {
		sets, err := parsePulsediveJSON([]byte(payload))
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", payload, err)
		}
		for target, s := range sets {
			if len(s) != 0 {
				t.Errorf("%s: %s = %v, want empty", payload, target, s)
			}
		}
	}
	if _, err := parsePulsediveJSON([]byte("<html>gateway error</html>")); err == nil {
		t.Error("non-JSON payload must return an error")
	}
}

func TestUpdateAllSkipsAPIFeedsWithoutKeys(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")

	var called []string
	fetch := func(url string) ([]byte, error) {
		called = append(called, url)
		return nil, errNotFound
	}
	sum := updateAllWith(t.TempDir(), fetch)

	for _, u := range called {
		if strings.Contains(u, "threatfox-api.abuse.ch") ||
			strings.Contains(u, "pulsedive.com/api") {
			t.Errorf("API feed fetched despite empty key: %s", u)
		}
	}
	for _, f := range sum.Failed {
		if f.Source == threatfoxFeed.Name || f.Source == pulsediveFeed.Name {
			t.Errorf("skipped-by-config feed recorded as failure: %+v", sum.Failed)
		}
	}
}

func TestSkipAPIFeedsLeavesSummaryClean(t *testing.T) {
	t.Setenv(envThreatFoxKey, "")
	t.Setenv(envPulsediveKey, "")

	var called []string
	fetch := func(url string) ([]byte, error) {
		called = append(called, url)
		return []byte("9.9.9.9\n"), nil
	}
	sum := updateAllWith(t.TempDir(), fetch)

	for _, u := range sum.Updated {
		if u.Sources == threatfoxFeed.Name || u.Sources == pulsediveFeed.Name {
			t.Errorf("skipped API feed produced summary entry: %+v", u)
		}
	}
	for _, f := range sum.Failed {
		if f.Source == threatfoxFeed.Name || f.Source == pulsediveFeed.Name {
			t.Errorf("skipped API feed recorded as failure: %+v", f)
		}
	}
}

func TestUpdateAllMergesAPIFeedsWhenKeysSet(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(envThreatFoxKey, "tf-secret")
	t.Setenv(envPulsediveKey, "pd-secret")

	tfURL, _ := threatfoxFeed.Build("tf-secret")
	pdURL, _ := pulsediveFeed.Build("pd-secret")

	tfCSV := strings.Join([]string{
		tfCSVHeader,
		`2001,2026-01-01 00:00:00,ip:port,"10.0.0.1:8080",c2,,,,,,,,`,
		`2002,2026-01-01 00:00:00,domain,tf.evil.example,phishing,,,,,,,,`,
		"2003,2026-01-01 00:00:00,sha256_hash," + tfSHA256 + ",dropper,,,,,,,,",
	}, "\n")
	pdJSON := `{"results":[` +
		`{"indicator":"10.0.0.2","type":"ip"},` +
		`{"indicator":"pd.evil.example","type":"domain"}]}`

	defaults := map[string]string{
		"bad_ips.txt":     "9.9.9.9\n",
		"bad_domains.txt": "textfeed.example\n",
		"bad_hashes.txt":  strings.Repeat("e", 64) + "\n",
		"tor_exits.txt":   "100.64.0.1\n",
	}
	responses := map[string][]byte{
		tfURL: buildSingleFileZip(t, "full.csv", tfCSV),
		pdURL: []byte(pdJSON),
	}
	for _, f := range textFeeds {
		responses[f.URL] = []byte(defaults[f.Target])
	}
	for _, f := range jsonFeeds {
		responses[f.URL] = []byte(kevSample)
	}
	fetch := func(url string) ([]byte, error) {
		if b, ok := responses[url]; ok {
			return b, nil
		}
		return nil, errNotFound
	}

	sum := updateAllWith(dir, fetch)

	for _, f := range sum.Failed {
		if f.Source == threatfoxFeed.Name || f.Source == pulsediveFeed.Name {
			t.Fatalf("API feeds must succeed: %+v", sum.Failed)
		}
	}

	ips := readFileMust(t, filepath.Join(dir, "tp", "bad_ips.txt"))
	if !strings.Contains(ips, "10.0.0.1") || !strings.Contains(ips, "10.0.0.2") ||
		!strings.Contains(ips, "9.9.9.9") {
		t.Errorf("bad_ips.txt missing merged API+text entries:\n%s", ips)
	}
	// Pulsedive runs after ThreatFox and re-reads the file ThreatFox
	// wrote, so its header wins while keeping ThreatFox's entries.
	if !strings.Contains(ips, "# Sources: "+pulsediveFeed.Name) {
		t.Errorf("bad_ips.txt Sources header wrong:\n%s", firstLines(ips))
	}

	domains := readFileMust(t, filepath.Join(dir, "tp", "bad_domains.txt"))
	if !strings.Contains(domains, "tf.evil.example") ||
		!strings.Contains(domains, "pd.evil.example") ||
		!strings.Contains(domains, "textfeed.example") {
		t.Errorf("bad_domains.txt missing merged entries:\n%s", domains)
	}

	hashes := readFileMust(t, filepath.Join(dir, "tp", "bad_hashes.txt"))
	if !strings.Contains(hashes, tfSHA256) || !strings.Contains(hashes, strings.Repeat("e", 64)) {
		t.Errorf("bad_hashes.txt missing ThreatFox/text hash entries:\n%s", hashes)
	}
	if !strings.Contains(hashes, "# Sources: "+threatfoxFeed.Name) {
		t.Errorf("bad_hashes.txt Sources header wrong:\n%s", firstLines(hashes))
	}

	var apiUpdated int
	for _, u := range sum.Updated {
		if u.Sources == threatfoxFeed.Name || u.Sources == pulsediveFeed.Name {
			apiUpdated++
		}
	}
	if apiUpdated < 4 { // TF: ips+domains+hashes, PD re-writes ips+domains
		t.Errorf("expected >=4 API-driven file updates, got %d: %+v",
			apiUpdated, sum.Updated)
	}
}

func firstLines(s string) string {
	lines := strings.SplitN(s, "\n", 7)
	return strings.Join(lines[:len(lines)-1], "\n")
}
