package usb

import (
	"os"
	"path/filepath"
	"strings"
)

// deviceInfo is one enumerated USB device; every platform fills it.
type deviceInfo struct {
	ID       string // e.g. USB\VID_16D0&PID_0753\ABC123 (win) or sysfs dir name
	Vid      string
	Pid      string
	Friendly string
	Class    string // "08" when a sibling interface exposes mass storage
}

// ifaceInfo is one USB interface entry "X:Y.Z" seen beside the devices.
type ifaceInfo struct {
	parent string // owning device dir name (part before ':')
	class  string // bInterfaceClass content
}

// readSmallFile returns trimmed file content or "" when unreadable.
func readSmallFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// scanSysfsDir walks the immediate entries of a sysfs USB devices root
// (normally /sys/bus/usb/devices). Device dirs carry readable
// idVendor+idProduct; interface dirs named "X:Y.Z" attribute
// bInterfaceClass "08" (mass storage) to their parent device. Entries
// are symlinks on real systems, so classification stats through them.
// Missing/unreadable fields skip that entry silently.
func scanSysfsDir(root string) []deviceInfo {
	devices, ifaces := collectSysfs(root)
	return classifyStorage(devices, ifaces)
}

// collectSysfs gathers raw device records and interface records.
func collectSysfs(root string) ([]deviceInfo, []ifaceInfo) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, nil
	}
	var devs []deviceInfo
	var ifaces []ifaceInfo
	for _, e := range entries {
		name := e.Name()
		info, err := os.Stat(filepath.Join(root, name))
		if err != nil || !info.IsDir() {
			continue
		}
		dir := filepath.Join(root, name)
		if i := strings.Index(name, ":"); i >= 0 {
			ifaces = append(ifaces, ifaceInfo{
				parent: name[:i],
				class:  readSmallFile(filepath.Join(dir, "bInterfaceClass")),
			})
			continue
		}
		vid := strings.ToLower(readSmallFile(filepath.Join(dir, "idVendor")))
		pid := strings.ToLower(readSmallFile(filepath.Join(dir, "idProduct")))
		if vid == "" || pid == "" {
			continue
		}
		friendly := readSmallFile(filepath.Join(dir, "product"))
		if friendly == "" {
			friendly = name
		}
		devs = append(devs, deviceInfo{ID: name, Vid: vid, Pid: pid, Friendly: friendly})
	}
	return devs, ifaces
}

// classifyStorage marks devices whose sibling interface carries class
// "08" (mass storage). Orphan interfaces attribute harmlessly.
func classifyStorage(devices []deviceInfo, ifaces []ifaceInfo) []deviceInfo {
	storage := map[string]bool{}
	for _, f := range ifaces {
		if f.class == "08" {
			storage[f.parent] = true
		}
	}
	for i := range devices {
		if storage[devices[i].ID] {
			devices[i].Class = "08"
		}
	}
	return devices
}
