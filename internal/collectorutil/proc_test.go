package collectorutil

import (
	"os"
	"testing"
)

func TestIsPrivateIP(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":       true,
		"10.1.2.3":        true,
		"192.168.1.5":     true,
		"172.16.0.9":      true,
		"::1":             true,
		"fe80::1":         true, // link-local
		"":                true, // fail-closed
		"not-an-ip":       true, // fail-closed
		"8.8.8.8":         false,
		"1.1.1.1":         false,
		"2606:4700::1111": false,
	}
	for ip, want := range cases {
		if got := IsPrivateIP(ip); got != want {
			t.Errorf("IsPrivateIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestIsSuspiciousUserlandPath(t *testing.T) {
	cases := map[string]bool{
		`C:\Users\bob\AppData\Local\Temp\evil.exe`: true,
		`C:\Users\bob\Downloads\tool.exe`:          true,
		`/tmp/malware.elf`:                         true,
		`/home/user/agent`:                         true,
		`C:\Windows\System32\svchost.exe`:          false,
		`C:\Program Files\App\app.exe`:             false,
		"/usr/bin/sshd":                            false,
		"":                                         false,
	}
	for path, want := range cases {
		if got := IsSuspiciousUserlandPath(path); got != want {
			t.Errorf("IsSuspiciousUserlandPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestLoadIOCFileMissing(t *testing.T) {
	got := LoadIOCFile(t.TempDir(), "tp/nope.txt")
	if len(got) != 0 {
		t.Fatalf("expected empty set for missing file, got %v", got)
	}
}

func TestLoadIOCFileParses(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := dir + "/" + rel
		if err := os.MkdirAll(dirOf(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("tp/bad_ips.txt", "# comment\n1.2.3.4\n\n5.6.7.8\n")
	got := LoadIOCFile(dir, "tp/bad_ips.txt")
	if !got["1.2.3.4"] || !got["5.6.7.8"] || len(got) != 2 {
		t.Fatalf("unexpected set: %v", got)
	}
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}
