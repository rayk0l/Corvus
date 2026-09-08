package collectorutil

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeProcMetadata struct {
	name     string
	exe      string
	startMS  int64
	nameErr  error
	exeErr   error
	startErr error
}

type orderedProcMetadata struct {
	startRead bool
	startMS   int64
}

func (p *orderedProcMetadata) Name(context.Context) (string, error) {
	if p.startRead {
		return "replacement.exe", nil
	}
	return "original.exe", nil
}
func (p *orderedProcMetadata) Exe(context.Context) (string, error) {
	return `C:\replacement.exe`, nil
}
func (p *orderedProcMetadata) CreateTime(context.Context) (int64, error) {
	p.startRead = true
	return p.startMS, nil
}

func (p fakeProcMetadata) Name(context.Context) (string, error)      { return p.name, p.nameErr }
func (p fakeProcMetadata) Exe(context.Context) (string, error)       { return p.exe, p.exeErr }
func (p fakeProcMetadata) CreateTime(context.Context) (int64, error) { return p.startMS, p.startErr }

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

func TestLookupProcessInfoRequiresStableStartTime(t *testing.T) {
	const startMS = int64(1700000000123)
	tests := []struct {
		name        string
		handles     []procMetadata
		factoryErr  error
		wantStart   bool
		wantName    string
		wantMissing string
	}{
		{
			name: "stable process instance",
			handles: []procMetadata{
				fakeProcMetadata{name: "agent.exe", exe: `C:\Agent\agent.exe`, startMS: startMS},
				fakeProcMetadata{startMS: startMS},
			},
			wantStart: true, wantName: "agent.exe",
		},
		{
			name: "PID reused during lookup",
			handles: []procMetadata{
				fakeProcMetadata{name: "old.exe", exe: `C:\Old\old.exe`, startMS: startMS},
				fakeProcMetadata{startMS: startMS + 1000},
			},
			wantMissing: "process_identity",
		},
		{name: "process exited before lookup", factoryErr: errors.New("process exited"), wantMissing: "executable_path,process_name,process_start_time"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			call := 0
			factory := func(context.Context, int32) (procMetadata, error) {
				if tt.factoryErr != nil {
					return nil, tt.factoryErr
				}
				handle := tt.handles[call]
				call++
				return handle, nil
			}
			got := lookupProcessInfo(context.Background(), 4242, factory)
			if got.PID != 4242 || got.Name != tt.wantName {
				t.Errorf("identity = %+v", got)
			}
			if tt.wantStart {
				want := time.UnixMilli(startMS).UTC()
				if got.StartTime == nil || !got.StartTime.Equal(want) {
					t.Errorf("StartTime = %v, want %s", got.StartTime, want)
				}
			} else if got.StartTime != nil || got.Exe != "" {
				t.Errorf("unstable lookup fabricated identity: %+v", got)
			}
			if strings.Join(got.ProcessMetadataUnavailable, ",") != tt.wantMissing {
				t.Errorf("unavailable = %v, want %q", got.ProcessMetadataUnavailable, tt.wantMissing)
			}
		})
	}
}

func TestLookupProcessInfoReadsStartBeforeProcessMetadata(t *testing.T) {
	const startMS = int64(1700000000123)
	first := &orderedProcMetadata{startMS: startMS}
	call := 0
	factory := func(context.Context, int32) (procMetadata, error) {
		call++
		if call == 1 {
			return first, nil
		}
		return fakeProcMetadata{startMS: startMS}, nil
	}
	got := lookupProcessInfo(context.Background(), 4242, factory)
	if got.Name != "replacement.exe" || got.StartTime == nil {
		t.Fatalf("metadata was not bracketed by process start checks: %+v", got)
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
