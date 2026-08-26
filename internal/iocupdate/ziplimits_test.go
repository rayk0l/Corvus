package iocupdate

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func openTestZip(t *testing.T, data []byte) *zip.Reader {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func findEntry(t *testing.T, zr *zip.Reader, name string) *zip.File {
	t.Helper()
	for _, f := range zr.File {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("entry %q not found", name)
	return nil
}

// Normal archives must keep working under the default caps.
func TestSafeReadZipEntryNormal(t *testing.T) {
	raw := buildTestZip(t, map[string]string{"a.txt": "hello world"})
	zr := openTestZip(t, raw)
	f := findEntry(t, zr, "a.txt")

	var seen int64
	got, err := safeReadZipEntry(f, &seen)
	if err != nil {
		t.Fatalf("normal entry must read fine: %v", err)
	}
	if string(got) != "hello world" {
		t.Errorf("round-trip mismatch: %q", got)
	}
	if seen != int64(len("hello world")) {
		t.Errorf("running total = %d, want %d", seen, len("hello world"))
	}
}

// A declared-oversized entry is rejected BEFORE decompression.
func TestZipEntryCapRejectsOversizedEntry(t *testing.T) {
	payload := strings.Repeat("A", 1000)
	raw := buildTestZip(t, map[string]string{"big.txt": payload})
	zr := openTestZip(t, raw)
	f := findEntry(t, zr, "big.txt")

	var seen int64
	if _, err := readZipEntryCapped(f, &seen, 512, 4096); err == nil {
		t.Fatal("entry above per-entry cap must be rejected")
	} else if !strings.Contains(err.Error(), "cap") {
		t.Errorf("error should mention the cap, got: %v", err)
	}
	if seen != 0 {
		t.Errorf("rejected entry must not count toward running total, seen=%d", seen)
	}
}

// The running decompressed total across entries is capped per archive.
func TestZipTotalCapEnforcedAcrossEntries(t *testing.T) {
	raw := buildTestZip(t, map[string]string{
		"one.txt": strings.Repeat("x", 600),
		"two.txt": strings.Repeat("y", 600),
	})
	zr := openTestZip(t, raw)

	var seen int64
	if _, err := readZipEntryCapped(findEntry(t, zr, "one.txt"), &seen, 1024, 900); err != nil {
		t.Fatalf("first entry within total cap must succeed: %v", err)
	}
	if _, err := readZipEntryCapped(findEntry(t, zr, "two.txt"), &seen, 1024, 900); err == nil {
		t.Fatal("second entry pushing total over cap must be rejected")
	}
	if seen != 600 {
		t.Errorf("seen after rejection = %d, want 600 (first entry only)", seen)
	}
}
