//go:build windows

package pathguard

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

// withFS replaces the OS seams. Any lstat of a path that is not
// drive-absolute fails the test: the guard must never hand a network or
// device path to a filesystem call.
func withFS(t *testing.T, entries map[string]fs.FileMode, links map[string]string, remoteDrives string) *[]string {
	t.Helper()
	oldLstat, oldReadlink, oldDrive := lstat, readlink, driveType
	t.Cleanup(func() { lstat, readlink, driveType = oldLstat, oldReadlink, oldDrive })
	var seen []string
	lstat = func(p string) (fs.FileInfo, error) {
		if Lexical(p) != "" {
			t.Fatalf("lstat called with non-local path %q", p)
		}
		seen = append(seen, p)
		mode, ok := entries[strings.ToLower(p)]
		if !ok {
			return nil, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
		}
		return fakeInfo{mode}, nil
	}
	readlink = func(p string) (string, error) {
		target, ok := links[strings.ToLower(p)]
		if !ok {
			return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrInvalid}
		}
		return target, nil
	}
	driveType = func(root string) uint32 {
		if strings.ContainsRune(strings.ToUpper(remoteDrives), rune(strings.ToUpper(root)[0])) {
			return windows.DRIVE_REMOTE
		}
		return windows.DRIVE_FIXED
	}
	return &seen
}

func TestCheckRejectsUNCWithoutFilesystemAccess(t *testing.T) {
	seen := withFS(t, nil, nil, "")
	for _, p := range []string{`\\attacker\share\x.exe`, `\\?\UNC\attacker\share\x.exe`, `\\attacker@SSL\DavWWWRoot\x.exe`} {
		if got := Reason(Check(p)); got != ReasonNetworkPath {
			t.Errorf("Check(%q) reason=%q; want %q", p, got, ReasonNetworkPath)
		}
	}
	if len(*seen) != 0 {
		t.Fatalf("UNC rejection must not touch the filesystem: %v", *seen)
	}
}

func TestCheckRejectsMappedNetworkDrive(t *testing.T) {
	seen := withFS(t, nil, nil, "Z")
	if got := Reason(Check(`Z:\tools\x.exe`)); got != ReasonNetworkDrive {
		t.Fatalf("reason=%q; want %q", got, ReasonNetworkDrive)
	}
	if len(*seen) != 0 {
		t.Fatalf("remote drive must be rejected before any lstat: %v", *seen)
	}
}

func TestCheckRejectsSymlinkComponentToUNC(t *testing.T) {
	withFS(t,
		map[string]fs.FileMode{`c:\data`: fs.ModeDir, `c:\data\link`: fs.ModeSymlink},
		map[string]string{`c:\data\link`: `\\attacker\share`},
		"")
	if got := Reason(Check(`C:\data\link\x.exe`)); got != ReasonNetworkPath {
		t.Fatalf("reason=%q; want %q", got, ReasonNetworkPath)
	}
}

func TestCheckRejectsUnreadableReparsePoint(t *testing.T) {
	withFS(t,
		map[string]fs.FileMode{`c:\users`: fs.ModeDir, `c:\users\a.exe`: fs.ModeIrregular},
		nil, "")
	if got := Reason(Check(`C:\users\a.exe`)); got != ReasonUnverified {
		t.Fatalf("reason=%q; want %q", got, ReasonUnverified)
	}
}

func TestCheckRejectsReparseLoop(t *testing.T) {
	withFS(t,
		map[string]fs.FileMode{`c:\a`: fs.ModeSymlink, `c:\b`: fs.ModeSymlink},
		map[string]string{`c:\a`: `C:\b`, `c:\b`: `C:\a`},
		"")
	if got := Reason(Check(`C:\a\x.exe`)); got != ReasonUnverified {
		t.Fatalf("reason=%q; want %q", got, ReasonUnverified)
	}
}

func TestCheckAcceptsLocalPathAndLocalJunction(t *testing.T) {
	withFS(t,
		map[string]fs.FileMode{
			`c:\program files`:                fs.ModeDir,
			`c:\program files\vendor`:         fs.ModeDir | fs.ModeIrregular,
			`d:\vendor`:                       fs.ModeDir,
			`d:\vendor\agent.exe`:             0,
			`c:\windows`:                      fs.ModeDir,
			`c:\windows\system32`:             fs.ModeDir,
			`c:\windows\system32\notepad.exe`: 0,
		},
		map[string]string{`c:\program files\vendor`: `D:\vendor`},
		"")
	for _, p := range []string{
		`C:\Windows\System32\notepad.exe`,
		`C:\Program Files\Vendor\agent.exe`,
		`C:\missing\x.exe`,
		`C:\`,
	} {
		if err := Check(p); err != nil {
			t.Errorf("Check(%q)=%v; want accepted", p, err)
		}
	}
}

func TestCheckRealLocalFilesystem(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(file); err != nil {
		t.Fatalf("local temp file rejected: %v", err)
	}
	system := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	if err := Check(system); err != nil {
		t.Fatalf("system file rejected: %v", err)
	}
	// Windows ships junctions such as "C:\Documents and Settings"; a local
	// junction must be followed and accepted, not reported as unverified.
	targetDir := filepath.Join(dir, "target")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "junction")
	if out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "mklink", "/J", junction, targetDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v: %s", err, out)
	}
	if err := Check(filepath.Join(junction, "x.exe")); err != nil {
		t.Fatalf("local junction rejected: %v", err)
	}
	if legacy := filepath.Join(os.Getenv("SystemDrive")+`\`, "Documents and Settings"); legacy != "" {
		if info, err := os.Lstat(legacy); err == nil && info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			if err := Check(filepath.Join(legacy, "Default", "NTUSER.DAT")); err != nil {
				t.Fatalf("built-in junction rejected: %v", err)
			}
		}
	}

	link := filepath.Join(dir, "remote")
	if err := os.Symlink(`\\corvus-test-host.invalid\share`, link); err != nil {
		t.Skipf("symlink creation unavailable (needs privilege or developer mode): %v", err)
	}
	if got := Reason(Check(filepath.Join(link, "x.exe"))); got != ReasonNetworkPath {
		t.Fatalf("real symlink to UNC reason=%q; want %q", got, ReasonNetworkPath)
	}
}
