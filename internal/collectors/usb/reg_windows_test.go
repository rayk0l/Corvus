//go:build windows

package usb

import "testing"

func TestFragmentExtraction(t *testing.T) {
	cases := map[string][2]string{
		"vid_16d0&pid_0753&mi_00": {"16d0", "0753"},
		"VID_2341&PID_8037":       {"2341", "8037"},
		"vid_2e8a":                {"2e8a", ""},
	}
	for in, want := range cases {
		lower := toLower(in)
		got := [2]string{fragment(lower, "vid_"), fragment(lower, "pid_")}
		if got != want {
			t.Errorf("fragment(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestKnownBadUSBTable(t *testing.T) {
	if len(knownBadUSB) < 15 {
		t.Errorf("expected >=15 known devices, got %d", len(knownBadUSB))
	}
	if desc, ok := knownBadUSB[[2]string{"16d0", "0753"}]; !ok ||
		desc != "Hak5 USB Rubber Ducky" {
		t.Errorf("rubber ducky entry wrong: %q %v", desc, ok)
	}
}

// Round-trip: registry fragment() output must feed MatchBadUSB — this
// guards the prefix regression where Check 1 could never match.
func TestMatchBadUSBRoundTrip(t *testing.T) {
	lower := toLower("VID_16D0&PID_0753&MI_00")
	vid, pid := fragment(lower, "vid_"), fragment(lower, "pid_")
	desc, ok := MatchBadUSB(vid, pid)
	if !ok || desc != "Hak5 USB Rubber Ducky" {
		t.Errorf("MatchBadUSB(%q,%q) = %q,%v; want Rubber Ducky,true", vid, pid, desc, ok)
	}
	if _, ok := MatchBadUSB("1d6b", "0001"); ok {
		t.Error("MatchBadUSB(1d6b,0001) should miss")
	}
	if _, ok := MatchBadUSB("16D0", "0753"); !ok {
		t.Error("MatchBadUSB must lowercase inputs before lookup")
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}
