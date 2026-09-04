//go:build windows

package vuln

import "testing"

func TestParseVersion(t *testing.T) {
	cases := map[string][]int{
		"1.2.3":             {1, 2, 3},
		"Chrome 120.0.6099": {120, 0, 6099},
		"v7 (build 5)":      {7}, // legacy parity: first numeric group only
		"":                  nil,
	}
	for in, want := range cases {
		got := parseVersion(in)
		if len(got) != len(want) {
			t.Errorf("parseVersion(%q) = %v want %v", in, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("parseVersion(%q)[%d]=%d want %d", in, i, got[i], want[i])
			}
		}
	}
}

func TestVersionLT(t *testing.T) {
	cases := []struct {
		inst, thr string
		want      bool
	}{
		{"1.0.0", "1.1.0", true},
		{"2.5", "2.4.9", false},
		{"7.7.7", "7.7.7", false}, // equal → assume patched
		{"", "1.0", false},        // unparsable → assume patched
		{"119", "120.0.1", true},
	}
	for _, c := range cases {
		if got := versionLT(c.inst, c.thr); got != c.want {
			t.Errorf("versionLT(%q,%q)=%v want %v", c.inst, c.thr, got, c.want)
		}
	}
}

func TestIsServerCVEOnClient(t *testing.T) {
	if !isServerCVEOnClient("CVE-x", "Acrobat Reader DC") {
		t.Error("Reader should be treated as client")
	}
	if isServerCVEOnClient("CVE-x", "SQL Server 2019") {
		t.Error("SQL Server is a server product")
	}
}
