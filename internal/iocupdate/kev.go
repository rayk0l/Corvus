package iocupdate

// CISA KEV → cve_database.json merge — port of legacy
// _merge_cisa_kev_into_cve_db. KEV entries land in a dedicated
// "CISA KEV (Known Exploited)" software group; existing entries are
// never mutated and duplicate CVE IDs are skipped.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type kevFeed struct {
	Vulnerabilities []struct {
		CveID             string `json:"cveID"`
		VulnerabilityName string `json:"vulnerabilityName"`
		Product           string `json:"product"`
		ShortDescription  string `json:"shortDescription"`
		DueDate           string `json:"dueDate"`
	} `json:"vulnerabilities"`
}

type genericCVEDB struct {
	Version     string            `json:"version"`
	Description string            `json:"description,omitempty"`
	Entries     []json.RawMessage `json:"entries"`
}

const kevGroupSoftware = "CISA KEV (Known Exploited)"
const kevGroupPattern = "__cisa_kev__"

// mergeKEV merges a raw CISA KEV JSON payload into the CVE database at
// dbPath (created as skeleton when missing). Returns unique CVE-ID
// counts before/after.
func mergeKEV(kevJSON []byte, dbPath string) (int, int, error) {
	var feed kevFeed
	if err := json.Unmarshal(kevJSON, &feed); err != nil {
		return 0, 0, fmt.Errorf("cannot parse CISA KEV JSON: %w", err)
	}
	if len(feed.Vulnerabilities) == 0 {
		return 0, 0, fmt.Errorf("CISA KEV feed has no vulnerabilities")
	}

	var db genericCVEDB
	db.Version = time.Now().Format("2006-01-02")
	db.Description = "Offline CVE database for endpoint vulnerability scanning"
	if raw, err := os.ReadFile(dbPath); err == nil && json.Valid(raw) {
		var parsed genericCVEDB
		if json.Unmarshal(raw, &parsed) == nil && len(parsed.Entries) > 0 {
			db = parsed
		}
	}

	existingIDs := map[string]bool{}
	for _, e := range db.Entries {
		var group struct {
			CVEs []struct {
				ID string `json:"id"`
			} `json:"cves"`
		}
		if json.Unmarshal(e, &group) == nil {
			for _, c := range group.CVEs {
				existingIDs[strings.ToUpper(c.ID)] = true
			}
		}
	}
	before := len(existingIDs)

	type newCVE struct {
		ID          string  `json:"id"`
		Name        string  `json:"name"`
		Severity    string  `json:"severity"`
		CVSS        float64 `json:"cvss"`
		Affected    string  `json:"affected"`
		Description string  `json:"description"`
		KBFix       string  `json:"kb_fix"`
	}

	var added []newCVE
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(v.CveID)
		if id == "" || existingIDs[id] {
			continue
		}
		desc := v.ShortDescription
		if desc == "" {
			desc = "Known exploited vulnerability."
		}
		added = append(added, newCVE{
			ID:          id,
			Name:        orDefault(v.VulnerabilityName, id),
			Severity:    "HIGH", // every KEV entry is actively exploited
			CVSS:        0,      // KEV carries no CVSS
			Affected:    orDefault(v.Product, "Unknown"),
			Description: fmt.Sprintf("%s [CISA KEV - Due: %s]", desc, orDefault(v.DueDate, "N/A")),
		})
		existingIDs[id] = true
	}

	if len(added) > 0 {
		groupIdx := -1
		for i, e := range db.Entries {
			var probe struct {
				Software string `json:"software"`
			}
			if json.Unmarshal(e, &probe) == nil && probe.Software == kevGroupSoftware {
				groupIdx = i
				break
			}
		}
		if groupIdx < 0 {
			fresh := map[string]any{
				"software": kevGroupSoftware,
				"pattern":  kevGroupPattern,
				"cves":     []newCVE{},
			}
			b, _ := json.Marshal(fresh)
			db.Entries = append(db.Entries, b)
			groupIdx = len(db.Entries) - 1
		}

		var group struct {
			Software string   `json:"software"`
			Pattern  string   `json:"pattern"`
			CVEs     []newCVE `json:"cves"`
		}
		if err := json.Unmarshal(db.Entries[groupIdx], &group); err != nil {
			return before, before, fmt.Errorf("KEV group unreadable: %w", err)
		}
		group.CVEs = append(group.CVEs, added...)
		b, _ := json.Marshal(group)
		db.Entries[groupIdx] = b
	}

	db.Version = time.Now().Format("2006-01-02")

	out, err := json.MarshalIndent(db, "", "  ")
	if err != nil {
		return before, before, err
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return before, before, err
	}
	if err := os.WriteFile(dbPath, out, 0o644); err != nil {
		return before, before, err
	}
	return before, len(existingIDs), nil
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
