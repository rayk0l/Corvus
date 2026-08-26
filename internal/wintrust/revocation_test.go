package wintrust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseRevokedList covers the curated-list format: one SHA-1
// thumbprint per line, '#' comments and blanks ignored, uppercase
// tolerated (normalized to lowercase), malformed lines skipped silently.
func TestParseRevokedList(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want map[string]bool
	}{
		{
			name: "comments and blanks ignored",
			in:   "# header comment\n\n   \n" + strings.Repeat("ab", 20) + "\n# trailing\n",
			want: map[string]bool{strings.Repeat("ab", 20): true},
		},
		{
			name: "uppercase normalized",
			in:   strings.ToUpper(strings.Repeat("cd", 20)),
			want: map[string]bool{strings.Repeat("cd", 20): true},
		},
		{
			name: "wrong length skipped",
			in:   "abcd\n" + strings.Repeat("ef", 20),
			want: map[string]bool{strings.Repeat("ef", 20): true},
		},
		{
			name: "non-hex garbage skipped",
			in:   strings.Repeat("g", 40) + "\n" + strings.Repeat("0", 40),
			want: map[string]bool{strings.Repeat("0", 40): true},
		},
		{
			name: "crlf line endings",
			in:   strings.Repeat("12", 20) + "\r\n" + strings.Repeat("34", 20) + "\r\n",
			want: map[string]bool{strings.Repeat("12", 20): true, strings.Repeat("34", 20): true},
		},
		{
			name: "empty data yields empty set",
			in:   "",
			want: map[string]bool{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRevokedList([]byte(tc.in))
			if len(got) != len(tc.want) {
				t.Fatalf("parsed %d entries (%v), want %d (%v)", len(got), got, len(tc.want), tc.want)
			}
			for k := range tc.want {
				if !got[k] {
					t.Errorf("thumbprint %q missing from parsed set", k)
				}
			}
		})
	}
}

func TestIsRevokedThumbprintEmpty(t *testing.T) {
	if isRevokedThumbprint("") {
		t.Error("empty thumbprint must never be reported revoked")
	}
}

func TestSetRevokedListPathLazyLoad(t *testing.T) {
	dir := t.TempDir()
	listed := strings.Repeat("ab", 20)
	p := filepath.Join(dir, "revoked_certs.txt")
	if err := os.WriteFile(p, []byte("# curated list\n"+strings.ToUpper(listed)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetRevokedListPath("") })

	SetRevokedListPath(p)
	if !isRevokedThumbprint(listed) {
		t.Error("listed thumbprint should be revoked")
	}
	if !isRevokedThumbprint(strings.ToUpper(listed)) {
		t.Error("query normalization failed for uppercase input")
	}
	if isRevokedThumbprint(strings.Repeat("ff", 20)) {
		t.Error("unlisted thumbprint must not be revoked")
	}
}

func TestIsRevokedMissingFile(t *testing.T) {
	t.Cleanup(func() { SetRevokedListPath("") })
	SetRevokedListPath(filepath.Join(t.TempDir(), "does_not_exist.txt"))
	if isRevokedThumbprint(strings.Repeat("ab", 20)) {
		t.Error("missing list file must behave as empty list, never an error")
	}
}
