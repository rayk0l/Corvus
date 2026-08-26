package collectorutil

import "testing"

func TestROT13(t *testing.T) {
	// UserAssist stores paths ROT13-encoded; round trip must hold.
	in := `C:\Program Files\7-Zip\7zFM.exe`
	if ROT13(ROT13(in)) != in {
		t.Fatalf("rot13 not involutive for %q", in)
	}
	// Classic sanity: URYYB -> HELLO
	if ROT13("URYYB") != "HELLO" {
		t.Error("URYYB should decode to HELLO")
	}
}

func TestMatchSuspiciousTool(t *testing.T) {
	cases := map[string]bool{
		"mimikatz.exe":       true,
		"PsExec64.exe":       true,
		"godpotato.exe":      true,
		"chisel.exe":         true,
		"nc.exe":             true,
		"ncat":               true,
		"notepad.exe":        false,
		"chrome.exe":         false,
		"searchengine.exe":   false, // 'seatbelt' must not match this
	}
	for name, want := range cases {
		if _, got := MatchSuspiciousTool(name); got != want {
			t.Errorf("MatchSuspiciousTool(%q)=%v want %v", name, got, want)
		}
	}
}
