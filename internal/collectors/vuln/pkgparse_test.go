package vuln

import (
	"reflect"
	"testing"
)

func TestParseDpkgStatus(t *testing.T) {
	data := []byte(`Package: sudo
Status: install ok installed
Priority: important
Version: 1.9.5p2-3
Description: provide limited super user privileges

Package: libc6
Status: install ok installed
Version: 2:2.36-9+deb12u4

Package: oldpkg
Status: deinstall ok config-files
Version: 1.0-1

Package: purgedpkg
Status: purge ok not-installed
Version: 2.0-1

Package: sudo
Status: install ok installed
Version: 9.9.9-1

Package: noversion
Status: install ok installed

`)
	got := ParseDpkgStatus(data)
	want := []Pkg{
		{Name: "sudo", Version: "1.9.5p2-3"},
		{Name: "libc6", Version: "2:2.36-9+deb12u4"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseDpkgStatus = %+v want %+v", got, want)
	}
}

func TestParseDpkgStatusEmpty(t *testing.T) {
	if got := ParseDpkgStatus(nil); len(got) != 0 {
		t.Errorf("nil input → %d pkgs, want 0", len(got))
	}
	if got := ParseDpkgStatus([]byte("\n\n\n")); len(got) != 0 {
		t.Errorf("blank input → %d pkgs, want 0", len(got))
	}
}

func TestParseDpkgStatusWrappedDescription(t *testing.T) {
	data := []byte("Package: wrapped\n" +
		"Status: install ok installed\n" +
		"Version: 1.2.3-1\n" +
		"Description: a very long description that wraps\n" +
		" onto the next indented line with Version: 9.9.9 inside\n" +
		" and another continuation line\n" +
		"\n" +
		"Package: plain\n" +
		"Status: install ok installed\n" +
		"Version: 4.5.6-2\n")
	got := ParseDpkgStatus(data)
	want := []Pkg{
		{Name: "wrapped", Version: "1.2.3-1"},
		{Name: "plain", Version: "4.5.6-2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseDpkgStatus = %+v want %+v", got, want)
	}
}

func TestParseRpmQA(t *testing.T) {
	data := []byte("openssh\t9.8p1\nsudo\t1.9.5p2\ncurl\n\t7.6.1\npolkit\t0.106\n")
	got := ParseRpmQA(data)
	want := []Pkg{
		{Name: "openssh", Version: "9.8p1"},
		{Name: "sudo", Version: "1.9.5p2"},
		{Name: "polkit", Version: "0.106"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseRpmQA = %+v want %+v", got, want)
	}
}

func TestUpstreamVersion(t *testing.T) {
	cases := map[string]string{
		"1.9.5p2-3":        "1.9.5p2", // debian revision cut
		"2:2.36-9+deb12u4": "2.36",    // epoch strip + revision cut
		"1:9.8p1-4":        "9.8p1",
		"8.4.0":            "8.4.0",        // rpm passthrough (no epoch/revision)
		"8.4.0-1ubuntu2.2": "8.4.0",        // cut at LAST dash
		"1.0-1-2":          "1.0-1",        // last dash is the separator
		"0:1.2.3":          "1.2.3",        // zero epoch stripped
		"  1.2.3-4  ":      "1.2.3",        // trim
		"notepoch:1.0":     "notepoch:1.0", // non-numeric epoch kept
		"1.0-":             "1.0",          // trailing dash
		"":                 "",
	}
	for in, want := range cases {
		if got := UpstreamVersion(in); got != want {
			t.Errorf("UpstreamVersion(%q) = %q want %q", in, got, want)
		}
	}
}

func TestKevProductMatches(t *testing.T) {
	cases := []struct {
		product, name string
		want          bool
	}{
		{"Langflow", "langflow-runtime", true},
		{"Craft CMS", "craftcms-core", true}, // "cms" <4 ignored
		{"Microsoft Exchange Server", "microsoft exchange server 2019", true},
		{"Adobe ColdFusion", "coldfusion 2021", false}, // ALL tokens: "adobe" absent
		{"Adobe ColdFusion", "adobe coldfusion 2021", true},
		{"Adobe Acrobat", "acrobat reader dc", false},  // adobe missing
		{"OpenBSD", "openssh 9.8", false},              // openbsd not in name
		{"Sudo", "sudo", true},                         // "sudo" is exactly 4 chars
		{"BIG-IP", "f5 big-ip traffic manager", false}, // big/ip both <4
		{"", "anything", false},                        // empty product
		{"   ", "anything", false},                     // blank product
	}
	for _, c := range cases {
		if got := KevProductMatches(c.product, c.name); got != c.want {
			t.Errorf("KevProductMatches(%q,%q)=%v want %v", c.product, c.name, got, c.want)
		}
	}
}
