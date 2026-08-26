package iocupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const seedFile = "" +
	"# ============================================================\n" +
	"# Corvus IOC Database\n" +
	"# Type: Malicious IPs\n" +
	"# Updated: 2026-01-01T00:00:00\n" +
	"# Sources: Old Feed + manual\n" +
	"# Count: 2 entries\n" +
	"# ============================================================\n" +
	"# [MANUAL] corporate proxy exclusion\n" +
	"10.0.0.1\n" +
	"# section: watchlist\n" +
	"1.1.1.1\n"

func TestReadExistingEntries(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad_ips.txt")
	if err := os.WriteFile(p, []byte(seedFile), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readExistingEntries(p)
	if len(got) != 2 || !got["10.0.0.1"] || !got["1.1.1.1"] {
		t.Errorf("expected only data entries, got %v", got)
	}
}

func TestReadManualCommentsSkipsAutoHeader(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad_ips.txt")
	if err := os.WriteFile(p, []byte(seedFile), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readManualComments(p)
	if strings.Contains(got, "Corvus IOC Database") || strings.Contains(got, "# Count:") {
		t.Errorf("auto header leaked into manual block:\n%s", got)
	}
	if !strings.Contains(got, "# [MANUAL] corporate proxy exclusion") ||
		!strings.Contains(got, "# section: watchlist") {
		t.Errorf("manual comments lost:\n%s", got)
	}
}

func TestWriteAndReupdateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad_ips.txt")
	if err := os.WriteFile(p, []byte(seedFile), 0o644); err != nil {
		t.Fatal(err)
	}

	existing := readExistingEntries(p)
	manual := readManualComments(p)
	merged := union(existing, parsePlainLines("2.2.2.2\n1.1.1.1\n"))
	writeIOCFile(p, merged, "Malicious IPs", "New Feed + manual", manual)

	out, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)

	if !strings.Contains(s, "10.0.0.1") || !strings.Contains(s, "2.2.2.2") {
		t.Errorf("entries lost after round trip:\n%s", s)
	}
	if !strings.Contains(s, "# [MANUAL] corporate proxy exclusion") ||
		!strings.Contains(s, "# section: watchlist") {
		t.Errorf("manual comments lost:\n%s", s)
	}
	if !strings.Contains(s, "# Count: 3 entries") {
		t.Errorf("header count wrong:\n%s", s)
	}
	if n := strings.Count(s, "\n1.1.1.1"); n != 1 && !strings.HasPrefix(s, "1.1.1.1") {
		t.Errorf("entry 1.1.1.1 duplicated %d times", n)
	}

	// Second full cycle: header must not leak into manual block,
	// counts stay exact.
	existing2 := readExistingEntries(p)
	manual2 := readManualComments(p)
	if strings.Contains(manual2, "Corvus IOC Database") || strings.Contains(manual2, "Count:") {
		t.Errorf("stale auto-header treated as manual comment:\n%s", manual2)
	}
	merged2 := union(existing2, parsePlainLines("3.3.3.3\n"))
	writeIOCFile(p, merged2, "Malicious IPs", "Another Feed + manual", manual2)
	out2, _ := os.ReadFile(p)
	if !strings.Contains(string(out2), "3.3.3.3") ||
		strings.Count(string(out2), "[MANUAL] corporate proxy exclusion") != 1 {
		t.Errorf("second cycle broke file contents:\n%s", out2)
	}
	if !strings.Contains(string(out2), "# Count: 4 entries") {
		t.Errorf("count should be 4 after second cycle:\n%s", out2)
	}
}

func TestReadMissingFileIsEmpty(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nonexistent.txt")
	if got := readExistingEntries(p); len(got) != 0 {
		t.Errorf("missing file should yield empty set, got %v", got)
	}
	if got := readManualComments(p); got != "" {
		t.Errorf("missing file should yield empty manual block, got %q", got)
	}
}

func TestSortedDeterministicOutput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.txt")
	writeIOCFile(p, map[string]bool{"9.9.9.9": true, "1.1.1.1": true, "5.5.5.5": true},
		"T", "s", "")
	out, _ := os.ReadFile(p)
	want := "1.1.1.1\n5.5.5.5\n9.9.9.9\n"
	if !strings.HasSuffix(string(out), want) {
		t.Errorf("entries not sorted:\n%s", out)
	}
}
