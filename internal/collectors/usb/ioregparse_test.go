package usb

import "testing"

const ioregSample = `+-o Root  <class IORegistryEntry, id 0x100000100, retain 12>
  +-o USB Rubber Ducky@14200000  <class AppleUSBDevice, id 0x100014420, registered, matched, active, busy 0>
        {
          "sessionID" = 1234567890
          "USB Product Name" = "USB Rubber Ducky"
          "USB Vendor Name" = "Hak5"
          "USB Vendor ID" = 5840
          "USB Product ID" = 1875
          "bDeviceClass" = 0
        }

  +-o Half Device@14210000  <class AppleUSBDevice, id 0x100014421>
        {
          "USB Product Name" = "Only Vendor"
          "USB Vendor ID" = 9025
        }

  +-o Arduino Leonardo@14230000  <class AppleUSBDevice, id 0x100014423, registered, matched, active, busy 0>
        {
          "USB Product Name" = "Arduino Leonardo"
          "USB Vendor ID" = 9025
          "USB Product ID" = 32823
        }
`

func TestParseIORegUSB(t *testing.T) {
	devices := parseIORegUSB([]byte(ioregSample))
	if len(devices) != 2 {
		t.Fatalf("got %d devices (%+v), want 2 (entry without both ids dropped)", len(devices), devices)
	}
	ducky, arduino := devices[0], devices[1]
	if ducky.Vid != "16d0" || ducky.Pid != "0753" {
		t.Errorf("ducky ids = %s/%s, want 16d0/0753 (decimal 5840/1875 as %%04x)", ducky.Vid, ducky.Pid)
	}
	if ducky.Friendly != "USB Rubber Ducky" {
		t.Errorf("ducky friendly = %q", ducky.Friendly)
	}
	if ducky.ID != "USB Rubber Ducky@14200000" {
		t.Errorf("ducky id = %q, want NodeName@addr from its own +-o header", ducky.ID)
	}
	if arduino.ID != "Arduino Leonardo@14230000" {
		t.Errorf("arduino id = %q, want fresh ID after entry boundary (not %q)",
			arduino.ID, ducky.ID)
	}
	if arduino.Vid != "2341" || arduino.Pid != "8037" {
		t.Errorf("arduino ids = %s/%s, want 2341/8037 (decimal 9025/32823)", arduino.Vid, arduino.Pid)
	}
	if arduino.Friendly != "Arduino Leonardo" {
		t.Errorf("arduino friendly = %q", arduino.Friendly)
	}
	if desc, ok := MatchBadUSB(ducky.Vid, ducky.Pid); !ok || desc != "Hak5 USB Rubber Ducky" {
		t.Errorf("parsed ducky ids must hit BadUSB table, got %q %v", desc, ok)
	}
}

func TestParseIORegUSBEmpty(t *testing.T) {
	for _, in := range [][]byte{nil, []byte(""), []byte("garbage\nno properties here")} {
		if got := parseIORegUSB(in); len(got) != 0 {
			t.Errorf("parseIORegUSB(%q) = %v, want empty", in, got)
		}
	}
}
