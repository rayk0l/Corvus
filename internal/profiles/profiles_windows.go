//go:build windows

package profiles

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"golang.org/x/sys/windows/registry"
)

// Seams so tests can prove a rejected ProfileImagePath is never opened.
var (
	statProfile    = os.Stat
	readProfileDir = os.ReadDir
)

const profileList = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

// Discover enumerates configured user profiles from the local registry.
// It opens no hive for writing and never loads a hive into the system registry.
func Discover(ctx context.Context) ([]core.UserProfile, error) {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, profileList, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, fmt.Errorf("open ProfileList: %w", err)
	}
	defer root.Close()
	sids, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("enumerate ProfileList: %w", err)
	}
	var out []core.UserProfile
	for _, sid := range sids {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if !strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-") {
			continue
		}
		key, err := registry.OpenKey(root, sid, registry.QUERY_VALUE)
		if err != nil {
			out = append(out, core.UserProfile{SID: sid})
			continue
		}
		path, valueType, readErr := key.GetStringValue("ProfileImagePath")
		key.Close()
		if readErr != nil || path == "" {
			out = append(out, core.UserProfile{SID: sid})
			continue
		}
		if valueType == registry.EXPAND_SZ {
			path, err = registry.ExpandString(path)
			if err != nil {
				out = append(out, core.UserProfile{SID: sid})
				continue
			}
		}
		loaded, loadedErr := registry.OpenKey(registry.USERS, sid, registry.QUERY_VALUE)
		if loadedErr == nil {
			loaded.Close()
		}
		out = append(out, inventoryProfile(sid, path, loadedErr == nil, loadedErr))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SID < out[j].SID })
	return out, nil
}

// inventoryProfile classifies one ProfileList entry. ProfileImagePath is
// attacker-controllable, so it passes the path guard before any filesystem
// call; a rejected path is recorded as inaccessible with its reason. A loaded
// hive is still read through the local registry, which needs no file access.
func inventoryProfile(sid, rawPath string, hiveLoaded bool, loadedErr error) core.UserProfile {
	path := filepath.Clean(rawPath)
	profile := core.UserProfile{SID: sid, Path: path, HivePath: filepath.Join(path, "NTUSER.DAT"), HiveLoaded: hiveLoaded}
	if err := firstGuardError(rawPath, path); err != nil {
		profile.PathNotAccessed = pathguard.Reason(err)
		if hive, err := OpenHive(profile); err == nil {
			profile.HiveAccessible = true
			hive.Close()
		}
		return profile
	}
	st, statErr := statProfile(path)
	if statErr == nil && st.IsDir() {
		_, err := readProfileDir(path)
		profile.Accessible = err == nil
	}
	profile.NotPresent = profileNotPresent(statErr, loadedErr)
	if profile.NotPresent {
		return profile
	}
	if hive, err := OpenHive(profile); err == nil {
		profile.HiveAccessible = true
		hive.Close()
	}
	return profile
}

func firstGuardError(paths ...string) error {
	for _, p := range paths {
		if err := pathguard.Check(p); err != nil {
			return err
		}
	}
	return nil
}

func profileNotPresent(statErr, loadedErr error) bool {
	return errors.Is(statErr, os.ErrNotExist) && errors.Is(loadedErr, registry.ErrNotExist)
}
