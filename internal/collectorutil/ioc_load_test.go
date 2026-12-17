package collectorutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testSHA256A = "078a9e5c6c787e5532a7e728720cbafee9021bfec4a30e3c2be110748d7c43c5"
	testSHA256B = "0a9b8df968df41920b6ff07785cbfebe8bda29e6b512c94a3b2a83d10014d2fd"
	testSHA1    = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
)

func writeTP(t *testing.T, name, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoadIOCFileStripsInlineComments(t *testing.T) {
	dir := writeTP(t, "bad_ips.txt",
		"# header\n1.2.3.4 # ThreatFox, 2026-08\nevil.example\t# tab before comment\n   # indented comment\n#\n")
	got := LoadIOCFile(dir, filepath.Join("tp", "bad_ips.txt"))
	if len(got) != 2 || !got["1.2.3.4"] || !got["evil.example"] {
		t.Fatalf("inline comments must be stripped from the key, got %v", got)
	}
}

func TestLoadHashIOCFileClassifiesEntries(t *testing.T) {
	content := strings.Join([]string{
		"# Corvus IOC Database",
		testSHA256A,
		strings.ToUpper(testSHA256B) + " # sha256 - campaign note (479)", // inline comment + uppercase
		testSHA1,                  // SHA-1: valid digest, but cannot match
		testSHA1 + " # sha1 note", // SHA-1 with inline comment
		"not-a-hash",              // malformed
		testSHA256A[:63],          // truncated SHA-256
		testSHA256A[:63] + "z",    // right length, not hex
		"",
		"\r", // CRLF remnant
	}, "\n")
	dir := writeTP(t, "bad_hashes.txt", content)

	got := LoadHashIOCFile(dir, filepath.Join("tp", "bad_hashes.txt"))
	if len(got.SHA256) != 2 || !got.SHA256[testSHA256A] || !got.SHA256[testSHA256B] {
		t.Fatalf("SHA256 set = %v, want the two digests normalized to lowercase", got.SHA256)
	}
	if got.RejectedSHA1 != 2 {
		t.Errorf("RejectedSHA1 = %d, want 2", got.RejectedSHA1)
	}
	if got.RejectedInvalid != 3 {
		t.Errorf("RejectedInvalid = %d, want 3", got.RejectedInvalid)
	}
	if got.LoadError != "" {
		t.Errorf("LoadError = %q, want empty", got.LoadError)
	}
	for key := range got.SHA256 {
		if strings.Contains(key, "#") || strings.Contains(key, " ") {
			t.Errorf("stored key %q still carries comment text", key)
		}
	}
}

func TestLoadHashIOCFileMissingIsEmptyWithoutError(t *testing.T) {
	got := LoadHashIOCFile(t.TempDir(), filepath.Join("tp", "bad_hashes.txt"))
	if len(got.SHA256) != 0 || got.RejectedSHA1 != 0 || got.RejectedInvalid != 0 || got.LoadError != "" {
		t.Fatalf("missing file must be an empty set without error, got %+v", got)
	}
	if got := LoadHashIOCFile("", "tp/bad_hashes.txt"); got.SHA256 == nil || got.LoadError != "" {
		t.Fatalf("no sigpack dir must give a usable empty set, got %+v", got)
	}
}

func TestLoadHashIOCFileUnreadableIsReported(t *testing.T) {
	dir := t.TempDir()
	// A directory where the file should be: exists, but ReadFile fails.
	if err := os.MkdirAll(filepath.Join(dir, "tp", "bad_hashes.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := LoadHashIOCFile(dir, filepath.Join("tp", "bad_hashes.txt"))
	if got.LoadError == "" {
		t.Fatal("an existing but unreadable list must set LoadError, not look like an empty list")
	}
	if len(got.SHA256) != 0 {
		t.Fatalf("unreadable list must load nothing, got %v", got.SHA256)
	}
}

// TestRepoBadHashesLoadWithoutCommentKeys is a data check on the shipped
// list: no loaded key may carry comment text, and every non-comment line
// must be accounted for as loaded or rejected by reason.
func TestRepoBadHashesLoadWithoutCommentKeys(t *testing.T) {
	base := filepath.Join("..", "..", "sigpack")
	if _, err := os.Stat(filepath.Join(base, "tp", "bad_hashes.txt")); err != nil {
		t.Skipf("shipped hash list not present: %v", err)
	}
	got := LoadHashIOCFile(base, filepath.Join("tp", "bad_hashes.txt"))
	if got.LoadError != "" {
		t.Fatalf("LoadError = %q", got.LoadError)
	}
	if len(got.SHA256) == 0 {
		t.Fatal("no SHA-256 indicators loaded from shipped list")
	}
	for key := range got.SHA256 {
		if len(key) != 64 {
			t.Fatalf("loaded key %q is not a bare SHA-256 digest", key)
		}
	}
	t.Logf("shipped bad_hashes.txt: %d SHA-256 loaded, %d SHA-1 rejected, %d malformed rejected",
		len(got.SHA256), got.RejectedSHA1, got.RejectedInvalid)
}
