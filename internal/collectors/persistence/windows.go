//go:build windows

package persistence

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"github.com/rayk0l/corvus/internal/profiles"

	"golang.org/x/sys/windows/registry"
)

// runKeyPaths mirrors legacy-python persistence_scanner run_keys list.
var runKeyPaths = []struct {
	root  registry.Key
	path  string
	label string
}{
	{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, "HKCU Run"},
	{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, "HKCU RunOnce"},
	{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Run`, "HKLM Run"},
	{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, "HKLM RunOnce"},
}

// platformEntries collects Windows registry Run keys + Startup folder items.
func legacyEntries() ([]rawEntry, error) {
	var entries []rawEntry

	for _, rk := range runKeyPaths {
		k, err := registry.OpenKey(rk.root, rk.path, registry.QUERY_VALUE)
		if err != nil {
			continue // key absent or access denied — skip
		}
		names, err := k.ReadValueNames(-1)
		if err != nil {
			k.Close()
			continue
		}
		for _, name := range names {
			val, _, err := k.GetStringValue(name)
			if err != nil {
				continue
			}
			entries = append(entries, rawEntry{source: rk.label, name: name, value: val})
		}
		k.Close()
	}

	for _, dir := range startupFolders() {
		items, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, it := range items {
			if it.IsDir() {
				continue
			}
			ext := filepath.Ext(it.Name())
			switch ext {
			case ".bat", ".cmd", ".vbs", ".js", ".ps1", ".hta":
				p := filepath.Join(dir, it.Name())
				if content, err := os.ReadFile(p); err == nil && len(content) < 64*1024 {
					entries = append(entries, rawEntry{
						source: "Startup Folder", name: it.Name(), value: string(content),
					})
				}
			}
		}
	}
	return entries, nil
}

func platformEntries(cfg *core.Config) ([]rawEntry, error) {
	if cfg == nil || len(cfg.UserProfiles) == 0 {
		return legacyEntries()
	}
	var entries []rawEntry
	var failures []error
	sourcesRead := 0
	for _, rk := range runKeyPaths {
		if rk.root != registry.LOCAL_MACHINE {
			continue
		}
		key, err := registry.OpenKey(rk.root, rk.path, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", rk.label, err))
			continue
		}
		names, err := key.ReadValueNames(-1)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", rk.label, err))
		} else {
			sourcesRead++
		}
		for _, name := range names {
			value, _, err := key.GetStringValue(name)
			if err == nil {
				entries = append(entries, rawEntry{source: rk.label, name: name, value: value})
			} else if err != registry.ErrUnexpectedType {
				failures = append(failures, err)
			}
		}
		key.Close()
	}
	for _, profile := range cfg.UserProfiles {
		if profile.Path == "" || !profile.Accessible {
			continue
		}
		hive, err := profiles.OpenHive(profile)
		if err != nil {
			failures = append(failures, fmt.Errorf("user hive %s: %w", profile.SID, err))
		} else {
			for _, item := range []struct{ path, label string }{
				{`Software\Microsoft\Windows\CurrentVersion\Run`, "Run"},
				{`Software\Microsoft\Windows\CurrentVersion\RunOnce`, "RunOnce"},
			} {
				values, readErr := hive.Values(item.path)
				if readErr != nil {
					failures = append(failures, fmt.Errorf("%s %s: %w", profile.SID, item.label, readErr))
				} else {
					sourcesRead++
				}
				for _, value := range values {
					entries = append(entries, rawEntry{source: profile.SID + " " + item.label,
						name: value.Name, value: value.String})
				}
			}
			hive.Close()
		}
		startup := filepath.Join(profile.Path, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`)
		if collectStartup(startup, &entries, &failures) {
			sourcesRead++
		}
	}
	if programdata := os.Getenv("ProgramData"); programdata != "" {
		if collectStartup(filepath.Join(programdata, `Microsoft\Windows\Start Menu\Programs\StartUp`), &entries, &failures) {
			sourcesRead++
		}
	}
	return entries, persistenceCoverageError(failures, sourcesRead)
}

func persistenceCoverageError(failures []error, sourcesRead int) error {
	if len(failures) == 0 {
		return nil
	}
	if sourcesRead > 0 {
		return core.NewPartialCoverageError(false, "persistence sources unavailable: %v", errors.Join(failures...))
	}
	return errors.Join(failures...)
}

func collectStartup(dir string, entries *[]rawEntry, failures *[]error) bool {
	items, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		*failures = append(*failures, fmt.Errorf("startup folder %s: %w", dir, err))
		return false
	}
	for _, item := range items {
		if item.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(item.Name())) {
		case ".bat", ".cmd", ".vbs", ".js", ".ps1", ".hta":
		default:
			continue
		}
		path := filepath.Join(dir, item.Name())
		// A startup entry can be a symlink to a network share; never follow it.
		if err := pathguard.Check(path); err != nil {
			*failures = append(*failures, fmt.Errorf("startup file %s: %w", path, err))
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			*failures = append(*failures, fmt.Errorf("startup file %s: %w", path, err))
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(file, 64*1024+1))
		file.Close()
		if readErr != nil || len(data) > 64*1024 {
			*failures = append(*failures, fmt.Errorf("startup file %s unreadable or over 64 KiB: %v", path, readErr))
			continue
		}
		*entries = append(*entries, rawEntry{source: dir, name: item.Name(), value: string(data)})
	}
	return true
}

func startupFolders() []string {
	var dirs []string
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		dirs = append(dirs, filepath.Join(appdata,
			`Microsoft\Windows\Start Menu\Programs\Startup`))
	}
	if programdata := os.Getenv("ProgramData"); programdata != "" {
		dirs = append(dirs, filepath.Join(programdata,
			`Microsoft\Windows\Start Menu\Programs\StartUp`))
	}
	return dirs
}
