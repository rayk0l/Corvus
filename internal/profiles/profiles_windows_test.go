//go:build windows

package profiles

import (
	"errors"
	"os"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"golang.org/x/sys/windows/registry"
)

func TestProfileNotPresent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		loadedErr error
		want      bool
	}{
		{"deleted local profile", os.ErrNotExist, registry.ErrNotExist, true},
		{"loaded hive with missing directory", os.ErrNotExist, nil, false},
		{"profile permission denied", os.ErrPermission, registry.ErrNotExist, false},
		{"hive permission denied", os.ErrNotExist, os.ErrPermission, false},
		{"available directory", nil, registry.ErrNotExist, false},
		{"wrapped missing directory", errors.Join(os.ErrNotExist), registry.ErrNotExist, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := profileNotPresent(tc.err, tc.loadedErr); got != tc.want {
				t.Fatalf("profileNotPresent(%v, %v)=%t; want %t", tc.err, tc.loadedErr, got, tc.want)
			}
		})
	}
}

func TestNetworkProfilePathIsNeverOpened(t *testing.T) {
	oldStat, oldRead := statProfile, readProfileDir
	t.Cleanup(func() { statProfile, readProfileDir = oldStat, oldRead })
	statProfile = func(p string) (os.FileInfo, error) {
		t.Fatalf("network profile path reached os.Stat: %s", p)
		return nil, nil
	}
	readProfileDir = func(p string) ([]os.DirEntry, error) {
		t.Fatalf("network profile path reached os.ReadDir: %s", p)
		return nil, nil
	}
	for _, raw := range []string{
		`\\corvus-test-host.invalid\profiles\alice`,
		`\\?\UNC\corvus-test-host.invalid\profiles\alice`,
	} {
		profile := inventoryProfile("S-1-5-21-1-2-3-1001", raw, false, registry.ErrNotExist)
		if profile.PathNotAccessed != pathguard.ReasonNetworkPath {
			t.Errorf("%s PathNotAccessed=%q; want %q", raw, profile.PathNotAccessed, pathguard.ReasonNetworkPath)
		}
		if profile.Accessible || profile.HiveAccessible || profile.NotPresent {
			t.Errorf("%s must be inaccessible and present: %+v", raw, profile)
		}
	}
	if _, err := OpenHive(core.UserProfile{SID: "S-1-5-21-1-2-3-1001", HivePath: `\\corvus-test-host.invalid\profiles\alice\NTUSER.DAT`}); pathguard.Reason(err) != pathguard.ReasonNetworkPath {
		t.Fatalf("OpenHive on network hive path err=%v; want network-path refusal", err)
	}
}

func TestLocalProfilePathStillInventoried(t *testing.T) {
	dir := t.TempDir()
	profile := inventoryProfile("S-1-5-21-1-2-3-1002", dir, false, registry.ErrNotExist)
	if profile.PathNotAccessed != "" || !profile.Accessible || profile.NotPresent {
		t.Fatalf("local profile %+v; want accessible with no refusal", profile)
	}
	missing := inventoryProfile("S-1-5-21-1-2-3-1003", dir+`\missing`, false, registry.ErrNotExist)
	if missing.PathNotAccessed != "" || !missing.NotPresent {
		t.Fatalf("deleted local profile %+v; want not present", missing)
	}
}
