package sigpack

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signedFixture(t *testing.T) (string, ed25519.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("1.2.3.4\n")
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	m := Manifest{
		SchemaVersion: 1, PackVersion: "test-1", CreatedAt: time.Now().UTC(), MinimumScannerVer: "1.0.0",
		Files: map[string]string{"tp/bad_ips.txt": hex.EncodeToString(sum[:])},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	if err := os.WriteFile(filepath.Join(dir, SignatureName), []byte(sig), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, pub
}

func TestVerifySignedPackAndDetectTampering(t *testing.T) {
	dir, pub := signedFixture(t)
	info, err := Verify(dir, pub, true, "1.0.0")
	if err != nil || !info.Ready() || !info.SignatureValid || info.FilesVerified != 1 || len(info.ManifestSHA256) != 64 {
		t.Fatalf("verify failed: info=%+v err=%v", info, err)
	}
	if _, err := Verify(dir, pub, true, "0.9.9"); err == nil {
		t.Fatal("older scanner accepted a signed pack")
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, pub, true, "1.0.0"); err == nil {
		t.Fatal("tampered pack accepted")
	}
}

func TestVerifyRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	m := Manifest{SchemaVersion: 1, PackVersion: "bad", Files: map[string]string{"../x": string(make([]byte, 64))}}
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, nil, false); err == nil {
		t.Fatal("unsafe path accepted")
	}
}

func TestVerifyRejectsUnmanifestedContent(t *testing.T) {
	dir, pub := signedFixture(t)
	if err := os.WriteFile(filepath.Join(dir, "tp", "injected.yar"), []byte("rule injected {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, pub, true, "1.0.0"); err == nil {
		t.Fatal("unmanifested content accepted")
	}
}

func TestVerifyRejectsLinkedContentDirectory(t *testing.T) {
	dir, pub := signedFixture(t)
	content := filepath.Join(dir, "tp")
	realContent := filepath.Join(dir, "real_tp")
	if err := os.Rename(content, realContent); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realContent, content); err != nil {
		t.Skipf("directory symlinks unavailable: %v", err)
	}
	if _, err := Verify(dir, pub, true, "1.0.0"); err == nil {
		t.Fatal("linked sigpack content directory accepted")
	}
}

func TestVerifyRejectsNonDirectoryContentRoot(t *testing.T) {
	dir, pub := signedFixture(t)
	if err := os.RemoveAll(filepath.Join(dir, "tp")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, pub, true, "1.0.0"); err == nil {
		t.Fatal("non-directory sigpack content root accepted")
	}
}

func TestMinimumScannerVersion(t *testing.T) {
	for _, tc := range []struct {
		minimum, scanner string
		release          bool
		wantError        bool
	}{
		{"3.3.0", "3.2.9", true, true},
		{"3.3.0", "3.3.0", true, false},
		{"3.3.0", "3.4.0", true, false},
		{"", "3.4.0", true, true},
		{"dev", "dev", false, false},
		{"dev", "3.4.0", true, true},
	} {
		err := checkMinimumVersion(tc.minimum, tc.scanner, tc.release)
		if (err != nil) != tc.wantError {
			t.Errorf("minimum=%q scanner=%q release=%t: err=%v", tc.minimum, tc.scanner, tc.release, err)
		}
	}
}

func TestBuildManifestUsesSourceDateEpoch(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1735689600")
	_, first, err := BuildManifest(dir, "3.3.0", "3.3.0")
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := BuildManifest(dir, "3.3.0", "3.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("same source epoch produced different manifests")
	}
}
