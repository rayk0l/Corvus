//go:build windows

package schedtask

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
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
