package iocupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const kevSample = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "vulnerabilities": [
    {
      "cveID": "CVE-2024-9999",
      "vulnerabilityName": "Acme RCE",
      "product": "Acme Server",
      "shortDescription": "Remote code execution in Acme.",
      "dueDate": "2026-02-01"
    },
    {
      "cveID": "CVE-2025-1111",
      "vulnerabilityName": "Beehive Auth Bypass",
      "product": "Beehive Gateway",
      "shortDescription": "Auth bypass.",
      "dueDate": "2026-03-01"
    }
  ]
}`

func seedCVEDB(t *testing.T) string {
	t.Helper()
	db := map[string]any{
		"version":     "2020-01-01",
		"description": "Offline CVE database for endpoint vulnerability scanning",
		"entries": []map[string]any{
			{
				"software": "Legacy App",
				"pattern":  "legacy.exe",
				"cves": []map[string]any{
					{"id": "CVE-2024-9999", "name": "Old entry", "severity": "CRITICAL",
						"cvss": 9.8, "affected": "<1.0", "description": "seeded", "kb_fix": ""},
				},
			},
		},
	}
	b, _ := json.Marshal(db)
	p := filepath.Join(t.TempDir(), "cve_database.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMergeKEV(t *testing.T) {
	p := seedCVEDB(t)

	before, after, err := mergeKEV([]byte(kevSample), p)
	if err != nil {
		t.Fatal(err)
	}
	if before != 1 || after != 2 {
		t.Errorf("counts = (%d,%d), want (1,2) — dup CVE-2024-9999 must be skipped", before, after)
	}

	raw, _ := os.ReadFile(p)
	var db struct {
		Version string `json:"version"`
		Entries []struct {
			Software string `json:"software"`
			Pattern  string `json:"pattern"`
			CVEs     []struct {
				ID       string  `json:"id"`
				Name     string  `json:"name"`
				Severity string  `json:"severity"`
				CVSS     float64 `json:"cvss"`
				Affected string  `json:"affected"`
			} `json:"cves"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &db); err != nil {
		t.Fatal(err)
	}

	if len(db.Entries) != 2 {
		t.Fatalf("expected original + KEV group, got %d groups", len(db.Entries))
	}
	if db.Entries[0].Software != "Legacy App" || len(db.Entries[0].CVEs) != 1 {
		t.Errorf("existing manual entry was mutated")
	}

	kev := db.Entries[1]
	if kev.Software != "CISA KEV (Known Exploited)" || kev.Pattern != "__cisa_kev__" {
		t.Fatalf("KEV group wrong: %+v", kev)
	}
	if len(kev.CVEs) != 1 || kev.CVEs[0].ID != "CVE-2025-1111" {
		t.Errorf("KEV group should hold only the new CVE, got %+v", kev.CVEs)
	}
	if kev.CVEs[0].Severity != "HIGH" || kev.CVEs[0].CVSS != 0 {
		t.Errorf("KEV severity mapping wrong: %+v", kev.CVEs[0])
	}
	if !strings.Contains(kev.CVEs[0].Name, "Beehive") {
		t.Errorf("vulnerabilityName not mapped: %q", kev.CVEs[0].Name)
	}
}

func TestMergeKEVInvalidJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cve_database.json")
	if _, _, err := mergeKEV([]byte("not json"), p); err == nil {
		t.Error("expected error on invalid JSON")
	}
}

func TestMergeKEVCreatesSkeletonWhenMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "cve_database.json")
	before, after, err := mergeKEV([]byte(kevSample), p)
	if err != nil {
		t.Fatal(err)
	}
	if before != 0 || after != 2 {
		t.Errorf("counts = (%d,%d), want (0,2)", before, after)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("db file not written: %v", err)
	}
}
