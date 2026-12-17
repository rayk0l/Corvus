//go:build windows

package collectorutil

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A planted binary earlier in PATH and a rewritten SystemRoot variable must not
// change which executable Corvus runs: the root comes from the kernel.
func TestSystemBinaryDerivesFromKernelSystemRoot(t *testing.T) {
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatalf("GetSystemWindowsDirectory: %v", err)
	}
	planted := t.TempDir()
	for _, name := range []string{"wevtutil.exe", "powershell.exe", "ipconfig.exe", "netsh.exe", "schtasks.exe"} {
		if err := os.WriteFile(filepath.Join(planted, name), []byte("not a binary"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", planted+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SystemRoot", planted)
	t.Setenv("windir", planted)

	for rel, want := range map[string]string{
		"wevtutil.exe":                          filepath.Join(root, "System32", "wevtutil.exe"),
		"ipconfig.exe":                          filepath.Join(root, "System32", "ipconfig.exe"),
		"netsh.exe":                             filepath.Join(root, "System32", "netsh.exe"),
		"schtasks.exe":                          filepath.Join(root, "System32", "schtasks.exe"),
		`WindowsPowerShell\v1.0\powershell.exe`: filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
	} {
		got, err := SystemBinary(rel)
		if err != nil {
			t.Fatalf("SystemBinary(%q): %v", rel, err)
		}
		if !strings.EqualFold(got, want) {
			t.Errorf("SystemBinary(%q) = %q, want %q", rel, got, want)
		}
		if strings.HasPrefix(strings.ToLower(got), strings.ToLower(planted)) {
			t.Errorf("SystemBinary(%q) = %q followed the planted environment", rel, got)
		}
		cmd := SystemCommand(context.Background(), rel, "/?")
		if cmd.Err != nil || !strings.EqualFold(cmd.Path, want) {
			t.Errorf("SystemCommand(%q) path=%q err=%v, want %q", rel, cmd.Path, cmd.Err, want)
		}
	}
}

func TestSystemBinaryUsesInjectedRoot(t *testing.T) {
	withSystemRoot(t, `D:\Win`, nil)
	got, err := SystemBinary(`WindowsPowerShell/v1.0/powershell.exe`)
	if err != nil || got != `D:\Win\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatalf("SystemBinary = %q, %v", got, err)
	}
}

func TestSystemBinaryRejectsEscapes(t *testing.T) {
	for _, rel := range []string{
		"",
		"wevtutil",
		`..\evil.exe`,
		`WindowsPowerShell\..\..\evil.exe`,
		`C:\Tools\evil.exe`,
		`C:evil.exe`,
		`\evil.exe`,
		`\\host\share\evil.exe`,
		`//host/share/evil.exe`,
	} {
		if got, err := SystemBinary(rel); err == nil {
			t.Errorf("SystemBinary(%q) = %q, want error", rel, got)
		}
	}
}

// When the root cannot be trusted the command must fail without a PATH search
// or execution, so callers report it as a collection failure.
func TestSystemCommandFailsClosed(t *testing.T) {
	cases := map[string]struct {
		root string
		err  error
	}{
		"api error":      {err: errors.New("boom")},
		"network root":   {root: `\\host\share\Windows`},
		"relative root":  {root: `Windows`},
		"empty api root": {root: ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			withSystemRoot(t, tc.root, tc.err)
			cmd := SystemCommand(context.Background(), "cmd.exe", "/c", "echo", "ran")
			if cmd.Err == nil || !errors.Is(cmd.Err, errSystemBinary) {
				t.Fatalf("Err = %v, want errSystemBinary", cmd.Err)
			}
			out, err := cmd.Output()
			if err == nil || len(out) != 0 {
				t.Fatalf("Output = %q, %v; want failure without execution", out, err)
			}
		})
	}
}

// Benign: a real System32 binary still runs through the helper.
func TestSystemCommandRunsLocalBinary(t *testing.T) {
	out, err := SystemCommand(context.Background(), "cmd.exe", "/c", "echo", "corvus-ok").Output()
	if err != nil {
		t.Fatalf("Output: %v", err)
	}
	if !strings.Contains(string(out), "corvus-ok") {
		t.Fatalf("Output = %q", out)
	}
}

func withSystemRoot(t *testing.T, root string, err error) {
	t.Helper()
	old := systemWindowsDirectory
	systemWindowsDirectory = func() (string, error) { return root, err }
	t.Cleanup(func() { systemWindowsDirectory = old })
}
