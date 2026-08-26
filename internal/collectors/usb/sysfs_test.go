package usb

import (
	"os"
	"path/filepath"
	"testing"
)

// Fixture mirrors /sys/bus/usb/devices layout minus the interface dirs:
// Windows hosts forbid ':' in directory names, so interface records are
// covered synthetically in TestClassifyStorage. Device dirs carry
// idVendor/idProduct/product. Entries are often symlinks on real
// systems, so the fixture also exercises a symlinked root.
func writeSysfsFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(rel string, files map[string]string) {
		dir := filepath.Join(root, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("1-1", map[string]string{
		"idVendor": "16D0", "idProduct": "0753", "product": "USB Rubber Ducky",
	})
	// HID device without product file -> friendly falls back to dir name.
	mk("1-2", map[string]string{"idVendor": "2341", "idProduct": "8037"})
	// Junk dir without ids is skipped silently.
	mk("junkdir", nil)
	return root
}

func assertDevices(t *testing.T, devices []deviceInfo) {
	t.Helper()
	byID := map[string]deviceInfo{}
	for _, d := range devices {
		byID[d.ID] = d
	}
	if len(devices) != 2 {
		t.Fatalf("got %d devices (%v), want 2", len(devices), devices)
	}
	d, ok := byID["1-1"]
	if !ok {
		t.Fatalf("device 1-1 missing: %v", devices)
	}
	if d.Vid != "16d0" || d.Pid != "0753" {
		t.Errorf("1-1 ids = %s/%s, want lowercased 16d0/0753", d.Vid, d.Pid)
	}
	if d.Friendly != "USB Rubber Ducky" {
		t.Errorf("1-1 friendly = %q, want product file value", d.Friendly)
	}
	h, ok := byID["1-2"]
	if !ok {
		t.Fatalf("device 1-2 missing: %v", devices)
	}
	if h.Friendly != "1-2" {
		t.Errorf("1-2 friendly = %q, want dir-name fallback", h.Friendly)
	}
	for _, junk := range []string{"junkdir"} {
		if _, ok := byID[junk]; ok {
			t.Errorf("%s should not appear as a device", junk)
		}
	}
}

func TestScanSysfsDir(t *testing.T) {
	root := writeSysfsFixture(t)

	linkRoot := filepath.Join(t.TempDir(), "links")
	if err := os.MkdirAll(linkRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	symlinked := true
	for _, e := range entries {
		if err := os.Symlink(filepath.Join(root, e.Name()), filepath.Join(linkRoot, e.Name())); err != nil {
			symlinked = false
			break
		}
	}

	t.Run("realdirs", func(t *testing.T) {
		assertDevices(t, scanSysfsDir(root))
	})
	if symlinked {
		t.Run("symlinked-entries", func(t *testing.T) {
			assertDevices(t, scanSysfsDir(linkRoot))
		})
	}
}

func TestScanSysfsDirMissingRoot(t *testing.T) {
	if got := scanSysfsDir(filepath.Join(t.TempDir(), "does-not-exist")); got != nil {
		t.Errorf("missing root should return nil, got %v", got)
	}
	if got := scanSysfsDir(""); got != nil {
		t.Errorf("empty root should return nil, got %v", got)
	}
}

// Interface attribution uses colon-carrying names as plain data here,
// since the host filesystem cannot represent them.
func TestClassifyStorage(t *testing.T) {
	devices := []deviceInfo{
		{ID: "1-1", Vid: "16d0", Pid: "0753", Friendly: "USB Rubber Ducky"},
		{ID: "1-2", Vid: "2341", Pid: "8037", Friendly: "1-2"},
	}
	ifaces := []ifaceInfo{
		{parent: "1-1", class: "08"}, // mass storage -> marks 1-1
		{parent: "1-2", class: "03"}, // HID -> ignored
		{parent: "9-9", class: "08"}, // orphan -> harmless
		{parent: "1-1", class: ""},   // unreadable class -> ignored
	}
	got := classifyStorage(devices, ifaces)
	if got[0].Class != "08" {
		t.Errorf("1-1 class = %q, want 08", got[0].Class)
	}
	if got[1].Class != "" {
		t.Errorf("1-2 class = %q, want empty", got[1].Class)
	}
	if got := classifyStorage(nil, ifaces); len(got) != 0 {
		t.Errorf("nil devices should stay empty, got %v", got)
	}
}
