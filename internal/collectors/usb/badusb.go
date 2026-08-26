// Package usb implements USB device analysis: known BadUSB hardware
// matching plus enumeration per platform (registry history on Windows,
// live sysfs state on Linux, ioreg on macOS).
package usb

import (
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "usb_scanner"

// knownBadUSB maps PREFIX-LESS lowercase vid/pid pairs to descriptions —
// the same shape fragment()/sysfs/ioreg produce. Port of legacy
// KNOWN_BADUSB_DEVICES (Hak5, Arduino HID, Pico, O.MG).
var knownBadUSB = map[[2]string]string{
	{"16d0", "0753"}: "Hak5 USB Rubber Ducky",
	{"16d0", "0bda"}: "Hak5 Bash Bunny",
	{"16d0", "0c02"}: "Hak5 Packet Squirrel",
	{"16d0", "0c04"}: "Hak5 Key Croc",
	{"16d0", "0c05"}: "Hak5 Screen Crab",
	{"16d0", "0c06"}: "Hak5 Shark Jack",
	{"2341", "8037"}: "Arduino Leonardo (HID injection capable)",
	{"2341", "8036"}: "Arduino Leonardo bootloader (HID capable)",
	{"1b4f", "9205"}: "SparkFun Pro Micro (HID injection capable)",
	{"1b4f", "9206"}: "SparkFun Pro Micro bootloader",
	{"2e8a", "0005"}: "Raspberry Pi Pico (BadUSB capable)",
	{"2e8a", "000a"}: "Raspberry Pi Pico W (BadUSB capable)",
	{"1d6b", "0137"}: "USB Armory (security research device)",
	{"16c0", "0486"}: "Teensy USB HID device (BadUSB capable)",
	{"16c0", "0487"}: "Teensy MIDI/Serial (BadUSB capable)",
	{"16d0", "11a4"}: "Possible O.MG Cable (attack tool)",
}

// MatchBadUSB lowercases inputs and does an exact pair lookup.
func MatchBadUSB(vid, pid string) (string, bool) {
	desc, ok := knownBadUSB[[2]string{strings.ToLower(vid), strings.ToLower(pid)}]
	return desc, ok
}

// badUSBFinding is the shared Check-1 shape used by every platform scan.
func badUSBFinding(d deviceInfo, desc string) core.Finding {
	f := core.NewFinding(moduleName, core.RiskHigh,
		fmt.Sprintf("Known BadUSB device connected: %s", desc),
		fmt.Sprintf("Device '%s' (%s) is on the known attack-hardware list. "+
			"If this device is not yours, treat the endpoint as compromised.",
			d.Friendly, strings.ToUpper(d.Vid+"/"+d.Pid)))
	f.Confidence = 90
	f.Details = map[string]any{
		"device_id": d.ID, "description": desc,
		"class": d.Class, "vid": d.Vid, "pid": d.Pid,
	}
	f.MitreID = "T1200"
	f.Remediation = "Disconnect the device; investigate what it may have executed or exfiltrated."
	return f
}
