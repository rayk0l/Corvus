package hosts

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

// writeHosts creates a temp hosts file and points the scanner at it by
// overriding the platform path via GOOS-specific env (SystemRoot on
// Windows). For non-Windows we test parse() directly.
func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseEntries(t *testing.T) {
	p := writeTemp(t, `
# comment
127.0.0.1 localhost
::1 localhost

10.0.0.5 evil.local bank.com # inline comment
0.0.0.0 ads.example.com tracker.net
`)
	entries, err := parse(p)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.ip+"|"+e.hostname)
	}
	want := "127.0.0.1|localhost ::1|localhost 10.0.0.5|evil.local 10.0.0.5|bank.com 0.0.0.0|ads.example.com 0.0.0.0|tracker.net"
	if strings.Join(got, " ") != want {
		t.Fatalf("parse mismatch:\n got: %s\nwant: %s", strings.Join(got, " "), want)
	}
}

func TestMatchesProtected(t *testing.T) {
	if !matchesProtected("mail.google.com", "google.com") {
		t.Error("subdomain should match protected domain")
	}
	if matchesProtected("notgoogle.com", "google.com") {
		t.Error("suffix-only match must not count")
	}
}

func TestParseMissingFileReportsError(t *testing.T) {
	if _, err := parse(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing hosts file must limit coverage")
	}
}

func TestScanCleanFile(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("end-to-end Scan() test uses the real OS hosts path; unit tests cover parsing")
	}
	// The real hosts file on a healthy machine contains only default
	// entries — scan must produce zero findings.
	s := New()
	fs, err := s.Scan(t.Context(), &core.Config{})
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	for _, f := range fs {
		if f.Risk == core.RiskCritical || f.Risk == core.RiskHigh {
			t.Errorf("unexpected high-risk finding on clean hosts: %s", f.Title)
		}
	}
}

func TestInterfaceCompliance(t *testing.T) {
	var _ core.Scanner = New()
}
