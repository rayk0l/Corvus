package pshistory

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPatternTableIntegrity(t *testing.T) {
	for _, pat := range patterns {
		if pat.re == nil || pat.desc == "" || pat.mitre == "" {
			t.Fatalf("incomplete pattern: %+v", pat)
		}
	}
}

func TestHistoryTextRemainsAnomalyWithoutRawSample(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows profile fixture")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ConsoleHost_history.txt")
	if err := os.WriteFile(path, []byte("powershell -enc QUJDREVGR0hJSktMTQ== -token SECRET_MARKER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &core.Config{UserProfiles: []core.UserProfile{{Path: home, Accessible: true}}}
	findings, err := New().Scan(t.Context(), cfg)
	if err != nil || len(findings) == 0 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("history class=%s", findings[0].EvidenceClass)
	}
	if sample, _ := findings[0].Details["sample"].(string); sample == "" || strings.Contains(sample, "SECRET_MARKER") {
		t.Fatal("history sample was not redacted")
	}
	if err := os.WriteFile(path, []byte("Get-Process\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err = New().Scan(t.Context(), cfg)
	if err != nil || len(findings) != 0 {
		t.Fatalf("benign history = %+v, %v", findings, err)
	}
}

func TestCriticalPatternsFire(t *testing.T) {
	cases := []struct {
		line string
		want string // substring of expected description
	}{
		{"Invoke-Mimikatz -DumpCreds", "Mimikatz"},
		{"powershell -enc SGVsbG8gd29ybGQgYXQgbGVhc3QyMA==", "Encoded PowerShell"},
		{"(New-Object Net.WebClient).DownloadFile('http://x','y')", "Download cradle"},
		{"Set-MpPreference -DisableRealTimeMonitoring $true", "Disable Defender"},
		{"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')", "AMSI bypass"},
	}
	for _, tc := range cases {
		matched := false
		for _, pat := range patterns {
			if pat.re.MatchString(tc.line) && contains(pat.desc, tc.want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("line %q did not produce expected %q finding", tc.line, tc.want)
		}
	}
}

func TestBenignLinesSilent(t *testing.T) {
	benign := []string{
		"Get-ChildItem C:\\Users",
		"git status",
		"Set-ExecutionPolicy RemoteSigned",
		"Import-Module AzureAD",
	}
	for _, line := range benign {
		for _, pat := range patterns {
			if pat.re.MatchString(line) {
				t.Errorf("benign line flagged by %q: %s", pat.desc, line)
			}
		}
	}
}

func contains(haystack, needle string) bool {
	return len(needle) > 0 && indexOf(haystack, needle) >= 0
}

func indexOf(h, n string) int {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return i
		}
	}
	return -1
}

var _ = core.RiskInfo

func TestHistoryFindingLocatesFirstMatchingLine(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows profile fixture")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ConsoleHost_history.txt")
	// Line numbers count raw lines, blank ones included, so an editor jumps to the match.
	content := "Get-Process\r\n\r\nGet-ChildItem\r\npowershell -enc QUJDREVGR0hJSktMTQ==\r\npowershell -enc QUJDREVGR0hJSktMTQ==\r\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &core.Config{UserProfiles: []core.UserProfile{{Path: home, Accessible: true}}}
	findings, err := New().Scan(t.Context(), cfg)
	if err != nil || len(findings) == 0 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	f := findings[0]
	if got, _ := f.Details[core.LocatorPath].(string); got != path {
		t.Fatalf("path = %q, want %q", got, path)
	}
	if got, _ := f.Details["line"].(int); got != 4 {
		t.Fatalf("line = %v, want 4", f.Details["line"])
	}
	if got, _ := f.Details["occurrences"].(int); got != 2 {
		t.Fatalf("occurrences = %v", f.Details["occurrences"])
	}
}
