package attackvec

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLnkSuspicious(t *testing.T) {
	bad := []byte("...cmdline: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -enc AAA...")
	if tok, ok := lnkSuspicious(bad); !ok || tok != "powershell" {
		t.Errorf("expected powershell token, got %q %v", tok, ok)
	}
	clean := []byte("shortcut to C:\\Program Files\\App\\app.exe")
	if _, bad := lnkSuspicious(clean); bad {
		t.Error("benign lnk flagged")
	}
}

func TestIsStagingPath(t *testing.T) {
	if !isStagingPath(`C:\Users\x\AppData\Local\Temp\a.iso`) {
		t.Error("temp should be staging")
	}
	if isStagingPath(`C:\Users\x\Desktop\a.iso`) {
		t.Error("desktop should not be staging")
	}
}

func TestDocsReasonChmLibrary(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a.chm", "b.chm", "c.chm"} {
		os.WriteFile(filepath.Join(dir, n), []byte{0x49, 0x54, 0x53, 0x46}, 0o644)
	}
	target := filepath.Join(dir, "d.chm")
	os.WriteFile(target, []byte{}, 0o644)

	reason, docs := docsReason(target)
	if !docs {
		t.Fatalf("CHM-rich dir should count as docs; reason=%q", reason)
	}
}

func TestDocsReasonSiblingExe(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "tool.exe"), []byte("MZ"), 0o644)
	target := filepath.Join(dir, "tool.chm")
	os.WriteFile(target, []byte{}, 0o644)
	if _, docs := docsReason(target); !docs {
		t.Error("stem-matching sibling exe should mark as bundled docs")
	}
}
