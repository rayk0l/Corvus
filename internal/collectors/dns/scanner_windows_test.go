//go:build windows

package dns

import "testing"

func TestParseDisplayDNS(t *testing.T) {
	sample := `
    Record Name. . . . . : example.com.
    Record Type. . . . . : 1

    Record Name. . . . . : mail.example.com
    Record Type. . . . . : 1

    Record Name. . . . . : _msdcs.corp.local.
    Record Type. . . . . : 33
`
	names := parseDisplayDNS(sample)
	want := []string{"example.com", "mail.example.com", "_msdcs.corp.local"}
	if len(names) != len(want) {
		t.Fatalf("got %v want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("names[%d]=%q want %q", i, names[i], want[i])
		}
	}
}

func TestDGADetection(t *testing.T) {
	cases := map[string]bool{
		"xjqzpvdrthwlmkue.com":       true,  // long, high entropy
		"qw7zp8dr4hw1mk2ue9x.com":    true,  // digit-heavy
		"google.com":                 false,
		"microsoft":                  false, // no TLD
		"ab.cd":                      false, // sld too short
	}
	for domain, want := range cases {
		if got := isPotentialDGA(domain); got != want {
			t.Errorf("isPotentialDGA(%q)=%v want %v", domain, got, want)
		}
	}
}

func TestTunnelingIndicator(t *testing.T) {
	tun := "a9f3k2p7q8z5m1n4b6v0c9x8z7e5r3t2y1u0i9o8p7l6k5j4h3g2f1d0s.example.com"
	ok := "mail.google.com"
	if !isTunnelingIndicator(tun) {
		t.Error("long-label domain should be flagged as tunneling")
	}
	if isTunnelingIndicator(ok) {
		t.Error("benign domain must not flag")
	}
}

func TestEntropy(t *testing.T) {
	if e := sldEntropy("google.com"); e > 3.0 {
		t.Errorf("google SLD entropy should be low, got %.2f", e)
	}
	if e := sldEntropy("xjqzpvdrthwlmkue.com"); e < 3.8 {
		t.Errorf("random SLD entropy should be high, got %.2f", e)
	}
}
