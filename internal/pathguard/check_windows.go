//go:build windows

package pathguard

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const maxReparseDepth = 8

// Seams for tests; production uses the real OS calls.
var (
	lstat     = os.Lstat
	readlink  = os.Readlink
	driveType = func(root string) uint32 {
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			return windows.DRIVE_UNKNOWN
		}
		return windows.GetDriveType(p)
	}
)

// Check rejects any path whose access could leave the endpoint. After the
// lexical rules it refuses drive letters that Windows reports as remote and
// walks every existing path component with Lstat, which opens the component
// itself rather than its target. A symlink, junction or other reparse point
// is accepted only if its target passes Check; one whose target cannot be
// read (for example a cloud-file placeholder) is rejected, because opening it
// could start a network fetch. Components that do not exist end the walk:
// the later open fails locally. Any other Lstat error is rejected, because
// an unreadable component could still be a reparse point.
//
// Check narrows but cannot close the window between the check and the
// caller's open; the README documents this residual race.
func Check(path string) error {
	return check(path, path, 0)
}

func check(original, path string, depth int) error {
	if reason := Lexical(path); reason != "" {
		return &Error{Path: original, Reason: reason}
	}
	local := localForm(path)
	if driveType(local[:3]) == windows.DRIVE_REMOTE {
		return &Error{Path: original, Reason: ReasonNetworkDrive}
	}
	return checkComponents(original, local, depth)
}

func checkComponents(original, local string, depth int) error {
	clean := filepath.Clean(local)
	root := clean[:3]
	rest := strings.TrimPrefix(clean[3:], `\`)
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, `\`)
	current := root
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := lstat(current)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return &Error{Path: original, Reason: ReasonUnverified}
		}
		if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
			continue
		}
		if depth >= maxReparseDepth {
			return &Error{Path: original, Reason: ReasonUnverified}
		}
		target, err := readlink(current)
		if err != nil || strings.TrimSpace(target) == "" {
			return &Error{Path: original, Reason: ReasonUnverified}
		}
		if Lexical(target) == ReasonRelativePath && !strings.HasPrefix(strings.ReplaceAll(target, "/", `\`), `\`) {
			target = filepath.Join(filepath.Dir(current), target)
		}
		remaining := append([]string{target}, parts[i+1:]...)
		next := strings.Join(remaining, `\`)
		if err := check(original, next, depth+1); err != nil {
			var guardErr *Error
			if errors.As(err, &guardErr) {
				return &Error{Path: original, Reason: guardErr.Reason}
			}
			return err
		}
		return nil
	}
	return nil
}
