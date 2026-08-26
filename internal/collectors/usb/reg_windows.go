//go:build windows

package usb

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

func enumSubkeys(root registry.Key, path string) []string {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	return names
}

func readStringValue(path, name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

// enumerateUSBDevices walks HKLM\SYSTEM\CurrentControlSet\Enum\USB.
func enumerateUSBDevices() []deviceInfo {
	const enumRoot = `SYSTEM\CurrentControlSet\Enum\USB`
	var out []deviceInfo
	for _, devKey := range enumSubkeys(registry.LOCAL_MACHINE, enumRoot) {
		lower := strings.ToLower(devKey)
		vid := fragment(lower, "vid_")
		pid := fragment(lower, "pid_")
		if vid == "" {
			continue
		}
		for _, inst := range enumSubkeys(registry.LOCAL_MACHINE, enumRoot+`\`+devKey) {
			instPath := enumRoot + `\` + devKey + `\` + inst
			d := deviceInfo{
				ID:       instPath,
				Vid:      vid,
				Pid:      pid,
				Friendly: readStringValue(instPath, "FriendlyName"),
				Class:    readStringValue(instPath, "Class"),
			}
			if d.Friendly == "" {
				d.Friendly = devKey
			}
			out = append(out, d)
		}
	}
	return out
}

func fragment(s, prefix string) string {
	i := strings.Index(s, prefix)
	if i < 0 {
		return ""
	}
	rest := s[i+len(prefix):]
	if j := strings.Index(rest, "&"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// countStorageDevices returns how many USBSTOR instances were seen.
func countStorageDevices() int {
	const storRoot = `SYSTEM\CurrentControlSet\Enum\USBSTOR`
	total := 0
	for _, devKey := range enumSubkeys(registry.LOCAL_MACHINE, storRoot) {
		total += len(enumSubkeys(registry.LOCAL_MACHINE, storRoot+`\`+devKey))
	}
	return total
}

// storageFriendlyNames samples friendly names of historical storage devices.
func storageFriendlyNames(max int) []string {
	const portableRoot = `SOFTWARE\Microsoft\Windows Portable Devices\Devices`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, portableRoot,
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	if len(names) > max {
		names = names[:max]
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE,
			portableRoot+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := sk.GetStringValue("FriendlyName")
		sk.Close()
		if err == nil && v != "" {
			out = append(out, v)
		}
	}
	return out
}
