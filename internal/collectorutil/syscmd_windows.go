//go:build windows

package collectorutil

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// systemWindowsDirectory is the kernel's view of %SystemRoot%. It is a seam
// for tests; production code always asks the OS.
var systemWindowsDirectory = windows.GetSystemWindowsDirectory

// SystemBinary returns the absolute path of rel under %SystemRoot%\System32.
//
// The root comes from GetSystemWindowsDirectory, not from the SystemRoot or
// PATH environment variables, so a planted binary earlier in PATH or an
// altered environment block cannot redirect an elevated scanner to
// attacker-controlled code. rel must be a plain relative path inside
// System32 (for example "wevtutil.exe" or
// `WindowsPowerShell\v1.0\powershell.exe`).
func SystemBinary(rel string) (string, error) {
	clean := filepath.Clean(strings.ReplaceAll(rel, "/", `\`))
	if rel == "" || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" ||
		strings.HasPrefix(clean, `\`) || clean == ".." ||
		strings.HasPrefix(clean, `..\`) || filepath.Ext(clean) != ".exe" {
		return "", fmt.Errorf("system binary %q must be a relative .exe path inside System32", rel)
	}
	root, err := systemWindowsDirectory()
	if err != nil {
		return "", fmt.Errorf("resolve system root: %w", err)
	}
	if !isDriveRoot(root) {
		return "", fmt.Errorf("system root %q is not a local drive path", root)
	}
	return filepath.Join(root, "System32", clean), nil
}

// SystemCommand is exec.CommandContext for a System32 binary resolved by
// SystemBinary. When resolution fails the returned command carries the error
// in Err, so Start, Run and Output fail without executing anything and the
// caller's existing failure/partial-coverage path reports it.
func SystemCommand(ctx context.Context, rel string, args ...string) *exec.Cmd {
	path, err := SystemBinary(rel)
	if err != nil {
		// Built by hand: exec.Command would run LookPath over PATH, which is
		// exactly the search this helper exists to avoid.
		return &exec.Cmd{
			Args: append([]string{filepath.Base(rel)}, args...),
			Err:  errors.Join(errSystemBinary, err),
		}
	}
	return exec.CommandContext(ctx, path, args...)
}

var errSystemBinary = errors.New("system binary not resolved")

func isDriveRoot(p string) bool {
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(('a' <= p[0] && p[0] <= 'z') || ('A' <= p[0] && p[0] <= 'Z'))
}
