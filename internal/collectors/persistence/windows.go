//go:build windows

package persistence

import (
	"os"
	"path/filepath"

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
func platformEntries() ([]rawEntry, error) {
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
