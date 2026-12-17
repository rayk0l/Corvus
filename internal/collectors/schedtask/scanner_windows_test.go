//go:build windows

package schedtask

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const sampleTask = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>EVILCORP\bob</Author></RegistrationInfo>
  <Principals><Principal id="Author">
    <RunLevel>HighestAvailable</RunLevel><UserId>S-1-5-18</UserId>
  </Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-nop -w hidden -enc SGVsbG8gd29ybGQxMjM0NTY=</Arguments>
    </Exec>
  </Actions>
</Task>`

func writeTemp(t *testing.T, name, content string) string {
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseAndAnalyseEvilTask(t *testing.T) {
	p := writeTemp(t, "EvilUpdate", sampleTask)
	task, err := parseTaskXML(p)
	if err != nil {
		t.Fatal(err)
	}
	if !task.hidden || !task.elevated || task.author != "EVILCORP\\bob" {
		t.Fatalf("parse wrong: %+v", task)
	}
	if len(task.actions) != 1 || task.actions[0].Command != "powershell.exe" {
		t.Fatalf("actions wrong: %+v", task.actions)
	}

	findings := analyse(task)
	if len(findings) == 0 {
		t.Fatal("evil task produced no findings")
	}
	top := findings[0]
	if top.Risk != core.RiskHigh {
		t.Errorf("want HIGH, got %v (%s)", top.Risk, top.Title)
	}
	if top.Details["hidden"] != true || top.Details["elevated"] != true {
		t.Error("details missing flags")
	}
	if top.EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("task configuration class=%s", top.EvidenceClass)
	}
	if _, exposed := top.Details["arguments"]; exposed {
		t.Fatal("default finding exposed task arguments")
	}
	if opted := analyse(task, true); len(opted) == 0 || opted[0].Details["arguments"] == nil {
		t.Fatal("sensitive evidence opt-in omitted task arguments")
	}
	if remediation := strings.ToLower(top.Remediation); strings.Contains(remediation, "delete") || strings.Contains(remediation, "schtasks /delete") {
		t.Fatalf("anomaly remediation is destructive: %s", top.Remediation)
	}
}

func TestWindowsHiddenPowerShellTaskRemainsContext(t *testing.T) {
	task := &parsedTask{name: "UninstallSMB1ClientTask", windows: true, elevated: true,
		actions: []execAction{{Command: `%windir%\system32\WindowsPowerShell\v1.0\powershell.exe`,
			Arguments: `-NoProfile -WindowStyle Hidden -Command "Write-Output test"`}}}
	findings := analyse(task)
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceContext || findings[0].Risk != core.RiskInfo {
		t.Fatalf("Windows hidden-window task = %+v, want INFO/CONTEXT", findings)
	}
	if _, exposed := findings[0].Details["arguments"]; exposed {
		t.Fatal("default finding exposed task arguments")
	}
}

func TestWindowsTaskWithEncodedPowerShellStillAlerts(t *testing.T) {
	task := &parsedTask{name: "UninstallSMB1ClientTask", windows: true, elevated: true,
		actions: []execAction{{Command: `%windir%\system32\WindowsPowerShell\v1.0\powershell.exe`,
			Arguments: `-WindowStyle Hidden -EncodedCommand SGVsbG8=`}}}
	findings := analyse(task)
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceAnomaly || findings[0].Risk != core.RiskHigh {
		t.Fatalf("encoded Windows task was weakened: %+v", findings)
	}
	lookalike := &parsedTask{name: "UninstallSMB1ClientTask", windows: true,
		actions: []execAction{{Command: `C:\Users\Public\powershell.exe`, Arguments: `-WindowStyle Hidden`}}}
	findings = analyse(lookalike)
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("user-writable lookalike was weakened: %+v", findings)
	}
}

func TestTaskXMLReadLimit(t *testing.T) {
	path := writeTemp(t, "large-task", strings.Repeat("x", 512*1024+1))
	if _, err := parseTaskXML(path); err == nil {
		t.Fatal("oversized task XML accepted")
	}
}

func TestTaskSchedulerFallbackOnlyForAccessDenied(t *testing.T) {
	path := filepath.Join(tasksDir, "ExampleTask")
	queries := 0
	query := func(context.Context, string) ([]byte, error) {
		queries++
		return []byte(sampleTask), nil
	}
	task, err := parseTaskWithFallback(context.Background(), path,
		func(string) (*parsedTask, error) { return nil, os.ErrPermission }, query)
	if err != nil || task == nil || len(task.actions) != 1 || queries != 1 {
		t.Fatalf("access-denied fallback task=%+v err=%v queries=%d", task, err, queries)
	}
	_, err = parseTaskWithFallback(context.Background(), path,
		func(string) (*parsedTask, error) { return nil, os.ErrNotExist }, query)
	if !errors.Is(err, os.ErrNotExist) || queries != 1 {
		t.Fatalf("missing task should not query Scheduler: err=%v queries=%d", err, queries)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = parseTaskWithFallback(ctx, path,
		func(string) (*parsedTask, error) { return nil, os.ErrPermission },
		func(ctx context.Context, _ string) ([]byte, error) { return nil, ctx.Err() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("fallback cancellation lost: %v", err)
	}
}

func TestTaskCoverageKeepsSuccessfulReadsAndGapsDistinct(t *testing.T) {
	failures := []error{os.ErrPermission}
	if err := taskCoverageError(nil, 2); err != nil {
		t.Fatalf("complete task reads: %v", err)
	}
	if err := taskCoverageError(nil, 0); err == nil {
		t.Fatal("empty scheduled-task source was reported complete")
	}
	if err := taskCoverageError(failures, 2); !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("successful task reads plus denial should be partial: %v", err)
	}
	longFailures := []error{errors.New("first"), errors.New("second"), errors.New("third"), errors.New("fourth")}
	if err := taskCoverageError(longFailures, 2); !strings.Contains(err.Error(), "4 scheduled task definitions") ||
		strings.Contains(err.Error(), "fourth") {
		t.Fatalf("task coverage error was not bounded: %v", err)
	}
	if err := taskCoverageError(failures, 0); errors.Is(err, core.ErrPartialCoverage) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("no task definition read should fail: %v", err)
	}
	if _, err := queryTaskDefinition(context.Background(), filepath.Join(t.TempDir(), "outside")); err == nil {
		t.Fatal("task query accepted a path outside the task root")
	}
}

func TestTrustedSignedSkipExcludesLOLBins(t *testing.T) {
	// LOLBins must NEVER be exempt via signature — cmd is MS-signed.
	if !trustedBinary("cmd /c dir") == false && trustedBinary("cmd.exe") {
		t.Error("lolbin exemption logic inverted")
	}
	// Nonexistent binary can't be trusted.
	if trustedBinary(`C:\nope\missing.exe`) {
		t.Error("missing file reported as trusted")
	}
}

func TestBinKey(t *testing.T) {
	cases := map[string]string{
		`powershell.exe`:                "powershell.exe",
		`"C:\Windows\System32\cmd.exe"`: "cmd.exe",
	}
	for in, want := range cases {
		if got := binKey(in); got != want {
			t.Errorf("binKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestNetworkTaskCommandIsNeverOpened(t *testing.T) {
	oldStat, oldSig := statTaskBinary, checkTaskSignature
	t.Cleanup(func() { statTaskBinary, checkTaskSignature = oldStat, oldSig })
	statTaskBinary = func(p string) (os.FileInfo, error) {
		t.Fatalf("network task command reached os.Stat: %s", p)
		return nil, nil
	}
	checkTaskSignature = func(p string) wintrust.Result {
		t.Fatalf("network task command reached signature verification: %s", p)
		return wintrust.Result{}
	}
	for _, command := range []string{
		`\\corvus-test-host.invalid\share\updater.exe`,
		`"\\?\UNC\corvus-test-host.invalid\share\updater.exe"`,
		`\\corvus-test-host.invalid@SSL\DavWWWRoot\updater.exe`,
	} {
		if trustedBinary(command) {
			t.Errorf("network command %s reported trusted", command)
		}
		if got := commandPathAccess(command); got != pathguard.ReasonNetworkPath {
			t.Errorf("commandPathAccess(%s)=%q; want %q", command, got, pathguard.ReasonNetworkPath)
		}
	}

	task := &parsedTask{name: "Updater",
		actions: []execAction{{Command: `\\corvus-test-host.invalid\share\powershell.exe`,
			Arguments: `-EncodedCommand SGVsbG8=`}}}
	findings := analyse(task)
	if len(findings) != 1 {
		t.Fatalf("encoded network-hosted task findings=%+v; want one", findings)
	}
	if got := findings[0].Details["command_path_access"]; got != pathguard.ReasonNetworkPath {
		t.Fatalf("finding command_path_access=%v; want %q", got, pathguard.ReasonNetworkPath)
	}
}

func TestLocalTaskCommandStillVerified(t *testing.T) {
	oldStat, oldSig := statTaskBinary, checkTaskSignature
	t.Cleanup(func() { statTaskBinary, checkTaskSignature = oldStat, oldSig })
	local := filepath.Join(t.TempDir(), "vendor-updater.exe")
	if err := os.WriteFile(local, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	verified := ""
	checkTaskSignature = func(p string) wintrust.Result {
		verified = p
		return wintrust.Result{Signed: true, Trusted: true}
	}
	if !trustedBinary(`"` + local + `"`) {
		t.Fatal("trusted local task binary was not exempted")
	}
	if verified != local {
		t.Fatalf("signature verified %q; want %q", verified, local)
	}
	if got := commandPathAccess(local); got != "" {
		t.Fatalf("local command annotated as %q", got)
	}
	if got := commandPathAccess("powershell.exe"); got != "" {
		t.Fatalf("bare command name annotated as %q", got)
	}
	task := &parsedTask{name: "Updater",
		actions: []execAction{{Command: `C:\Users\Public\powershell.exe`, Arguments: `-WindowStyle Hidden`}}}
	findings := analyse(task)
	if len(findings) != 1 {
		t.Fatalf("local lookalike findings=%+v; want one", findings)
	}
	if _, annotated := findings[0].Details["command_path_access"]; annotated {
		t.Fatal("local command path must not carry a not-accessed annotation")
	}
}

// A task whose action is an untrusted binary in a user-writable location must
// not stay silent, including under \Microsoft\Windows\.
func TestUntrustedTaskBinaryInUserWritableLocation(t *testing.T) {
	oldStat, oldSig := statTaskBinary, checkTaskSignature
	t.Cleanup(func() { statTaskBinary, checkTaskSignature = oldStat, oldSig })
	exists := writeTemp(t, "stub.exe", "x")
	info, err := os.Stat(exists)
	if err != nil {
		t.Fatal(err)
	}
	statTaskBinary = func(string) (os.FileInfo, error) { return info, nil }

	windowsTask := func(command string) *parsedTask {
		return &parsedTask{
			name:    "D8F3A1",
			path:    `C:\Windows\System32\Tasks\Microsoft\Windows\DeviceHealth\D8F3A1`,
			author:  "Microsoft Corporation",
			windows: true,
			actions: []execAction{{Command: command}},
		}
	}
	systemRoot := defaultSystemRoot()
	drive := filepath.VolumeName(systemRoot)
	tests := []struct {
		name    string
		command string
		trusted bool
		want    int
	}{
		{"unsigned ProgramData exe under DeviceHealth", drive + `\ProgramData\windows-check-tools.exe`, false, 1},
		{"quoted Users Public exe", `"` + drive + `\Users\Public\winsvc.exe"`, false, 1},
		{"Windows Temp exe", filepath.Join(systemRoot, "Temp", "svchost.exe"), false, 1},
		{"unexpanded TEMP", `%TEMP%\updater.exe`, false, 1},
		{"user AppData Local Temp", drive + `\Users\alice\AppData\Local\Temp\x.exe`, false, 1},
		{"traversal out of ProgramData", drive + `\ProgramData\..\Windows\System32\svc.exe`, false, 0},
		{"signed vendor exe in ProgramData", drive + `\ProgramData\Vendor\updater.exe`, true, 0},
		{"System32 binary", filepath.Join(systemRoot, "System32", "svchost.exe"), false, 0},
		{"network path is not classified", `\\corvus-test-host.invalid\share\x.exe`, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkTaskSignature = func(string) wintrust.Result {
				return wintrust.Result{Signed: tt.trusted, Trusted: tt.trusted}
			}
			findings := analyse(windowsTask(tt.command))
			if len(findings) != tt.want {
				t.Fatalf("findings=%+v; want %d", findings, tt.want)
			}
			if tt.want == 0 {
				return
			}
			f := findings[0]
			if f.EvidenceClass != core.EvidenceAnomaly || f.Risk != core.RiskHigh || f.Confidence != 75 {
				t.Fatalf("class/risk/conf = %s/%s/%d", f.EvidenceClass, f.Risk, f.Confidence)
			}
			if !strings.Contains(f.Title, "user-writable location") {
				t.Fatalf("title = %q", f.Title)
			}
		})
	}
}

// The new case comes after the existing ones: a LOLBin with suspicious
// arguments keeps its original classification even from a writable path.
func TestUserWritableCaseDoesNotReorderExistingCases(t *testing.T) {
	task := &parsedTask{name: "Updater", author: "EVILCORP\\bob",
		actions: []execAction{{Command: `C:\ProgramData\powershell.exe`, Arguments: `-EncodedCommand SGVsbG8=`}}}
	findings := analyse(task)
	if len(findings) != 1 || findings[0].Confidence != 70 || !strings.HasPrefix(findings[0].Title, "Suspicious scheduled task:") {
		t.Fatalf("findings=%+v", findings)
	}
}
