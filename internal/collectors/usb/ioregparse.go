package usb

import (
	"fmt"
	"strconv"
	"strings"
)

// parseIORegUSB parses `ioreg -p IOUSB -l` output. Each tree node starts
// at a line beginning with "+-o " (entry boundary); its "NodeName@addr"
// header becomes the entry's correlatable ID. Properties of
// interest are decimal "USB Vendor ID"/"USB Product ID" and quoted
// "USB Product Name". Ids convert to lowercase zero-padded hex. Entries
// without BOTH ids are dropped.
func parseIORegUSB(out []byte) []deviceInfo {
	var devices []deviceInfo
	var cur deviceInfo
	haveVID, havePID := false, false
	flush := func() {
		if haveVID && havePID {
			devices = append(devices, cur)
		}
		cur = deviceInfo{}
		haveVID, havePID = false, false
	}
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "+-o ") {
			flush()
			cur.ID = ioregNodeName(line)
			continue
		}
		if v, ok := ioregDecimal(line, `"USB Vendor ID"`); ok {
			cur.Vid = fmt.Sprintf("%04x", v)
			haveVID = true
		} else if v, ok := ioregDecimal(line, `"USB Product ID"`); ok {
			cur.Pid = fmt.Sprintf("%04x", v)
			havePID = true
		} else if s, ok := ioregString(line, `"USB Product Name"`); ok {
			cur.Friendly = s
		}
	}
	flush()
	return devices
}

// ioregNodeName extracts the "NodeName@address" header of a "+-o ..."
// registry line, e.g. "Ducky@14300000" from
// `+-o Ducky@14300000  <class AppleUSBDevice, ...>`.
func ioregNodeName(line string) string {
	rest := strings.TrimPrefix(line, "+-o ")
	if i := strings.IndexByte(rest, '<'); i >= 0 {
		rest = rest[:i]
	}
	return strings.TrimSpace(rest)
}

func ioregDecimal(line, key string) (int, bool) {
	v, ok := ioregValue(line, key)
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, false
	}
	return n, true
}

func ioregString(line, key string) (string, bool) {
	v, ok := ioregValue(line, key)
	if !ok || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return "", false
	}
	return v[1 : len(v)-1], true
}

func ioregValue(line, key string) (string, bool) {
	if !strings.HasPrefix(line, key+" = ") {
		return "", false
	}
	return strings.TrimSpace(line[len(key)+3:]), true
}
