package iocupdate

// API-key feeds — port of legacy _fetch_threatfox_full /
// _fetch_pulsedive_feed (ioc_updater.py:537,615).
//
// Keys live ONLY in env vars (CORVUS_THREATFOX_KEY /
// CORVUS_PULSEDIVE_KEY) — never config.json, never CLI flags, so keys
// can't leak into reports or repos (Phase-0 sanitization philosophy).
// An empty key means the feed is skipped with a notice and zero
// network calls; it is never an error and never blocks other feeds.

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	envThreatFoxKey = "CORVUS_THREATFOX_KEY"
	envPulsediveKey = "CORVUS_PULSEDIVE_KEY"

	threatfoxURLTemplate = "https://threatfox-api.abuse.ch/v2/files/exports/%s/full.csv.zip"
	pulsediveURLTemplate = "https://pulsedive.com/api/explore.php" +
		"?q=risk%%3Ahigh+OR+risk%%3Acritical&limit=1000&pretty=1&key=%s"
)

type apiFeed struct {
	Name    string
	Targets []string // subset of bad_ips.txt / bad_domains.txt / bad_hashes.txt
	Build   func(key string) (url string, err error)
	Parse   func(payload []byte) (sets map[string]map[string]bool, err error)
}

var threatfoxFeed = apiFeed{
	Name:    "ThreatFox full export",
	Targets: []string{"bad_ips.txt", "bad_domains.txt", "bad_hashes.txt"},
	Build: func(key string) (string, error) {
		return fmt.Sprintf(threatfoxURLTemplate, url.PathEscape(key)), nil
	},
	Parse: parseThreatFoxZip,
}

var pulsediveFeed = apiFeed{
	Name:    "Pulsedive high-risk IOCs",
	Targets: []string{"bad_ips.txt", "bad_domains.txt", "bad_hashes.txt"},
	Build: func(key string) (string, error) {
		return fmt.Sprintf(pulsediveURLTemplate, url.QueryEscape(key)), nil
	},
	Parse: parsePulsediveJSON,
}

var apiFeeds = []apiFeed{threatfoxFeed, pulsediveFeed}

// isAPIFeedURL reports whether a URL belongs to an API-key feed, so
// UpdateAll can route it to the longer download timeout.
func isAPIFeedURL(u string) bool {
	return strings.HasPrefix(u, "https://threatfox-api.abuse.ch/") ||
		strings.HasPrefix(u, "https://pulsedive.com/api/")
}

// strictIPv4Re validates octet ranges (0-255) — the loose dotted-quad
// shape check in parsers.go accepts nonsense like 999.1.2.3.
var strictIPv4Re = regexp.MustCompile(
	`^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$`)

func newAPISets() map[string]map[string]bool {
	return map[string]map[string]bool{
		"bad_ips.txt":     {},
		"bad_domains.txt": {},
		"bad_hashes.txt":  {},
	}
}

// parseThreatFoxZip unpacks the full.csv.zip export and splits rows by
// ioc_type. CSV columns per legacy:
// ioc_id,date,ioc_type,ioc_value,threat_type,... (2=type, 3=value).
func parseThreatFoxZip(payload []byte) (map[string]map[string]bool, error) {
	out := newAPISets()
	zr, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return out, fmt.Errorf("ThreatFox export is not a valid ZIP: %w", err)
	}
	var csvEntry *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			csvEntry = f
			break
		}
	}
	if csvEntry == nil {
		return out, fmt.Errorf("ThreatFox ZIP contains no CSV file")
	}
	var seen int64
	csvData, err := safeReadZipEntry(csvEntry, &seen)
	if err != nil {
		return out, fmt.Errorf("ThreatFox ZIP: cannot read %s: %w", csvEntry.Name, err)
	}

	cr := csv.NewReader(bytes.NewReader(csvData))
	cr.FieldsPerRecord = -1 // tolerate ragged rows like legacy split(",", 4)
	rows, err := cr.ReadAll()
	if err != nil {
		return out, fmt.Errorf("ThreatFox CSV parse error: %w", err)
	}
	for i, row := range rows {
		if i == 0 { // header row
			continue
		}
		if len(row) < 4 {
			continue
		}
		iocType := strings.ToLower(strings.TrimSpace(row[2]))
		iocValue := strings.ToLower(strings.TrimSpace(row[3]))
		routeAPIIOC(out, iocType, iocValue)
	}
	return out, nil
}

type pulsediveResponse struct {
	Results []struct {
		Indicator string `json:"indicator"`
		Type      string `json:"type"`
	} `json:"results"`
}

// parsePulsediveJSON routes explore.php results by declared type.
// Empty results → empty sets, no error.
func parsePulsediveJSON(payload []byte) (map[string]map[string]bool, error) {
	out := newAPISets()
	var resp pulsediveResponse
	if err := json.Unmarshal(payload, &resp); err != nil {
		return out, fmt.Errorf("cannot parse Pulsedive JSON: %w", err)
	}
	for _, r := range resp.Results {
		value := strings.ToLower(strings.TrimSpace(r.Indicator))
		iocType := strings.ToLower(strings.TrimSpace(r.Type))
		routeAPIIOC(out, iocType, value)
	}
	return out, nil
}

// routeAPIIOC files one lowercased IOC under its target set. Unknown
// types are skipped silently; hash typing is strict — the type itself
// must say hash (no heuristic sniffing).
func routeAPIIOC(sets map[string]map[string]bool, iocType, value string) {
	switch iocType {
	case "ip:port":
		ip := value
		if i := strings.IndexByte(ip, ':'); i >= 0 {
			ip = ip[:i]
		}
		if strictIPv4Re.MatchString(ip) {
			sets["bad_ips.txt"][ip] = true
		}
	case "ip":
		if strictIPv4Re.MatchString(value) {
			sets["bad_ips.txt"][value] = true
		}
	case "domain":
		if strings.Contains(value, ".") && !ipv4Re.MatchString(value) {
			sets["bad_domains.txt"][value] = true
		}
	default:
		if value == "" {
			return
		}
		if iocType == "hash" || strings.HasSuffix(iocType, "_hash") {
			sets["bad_hashes.txt"][value] = true
		}
	}
}
