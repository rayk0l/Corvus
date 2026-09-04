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
		SchemaVersion: 1, PackVersion: "test-1", CreatedAt: time.Now().UTC(),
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
	info, err := Verify(dir, pub, true)
	if err != nil || !info.Ready() || !info.SignatureValid || info.FilesVerified != 1 {
		t.Fatalf("verify failed: info=%+v err=%v", info, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir, pub, true); err == nil {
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
	if _, err := Verify(dir, pub, true); err == nil {
		t.Fatal("unmanifested content accepted")
	}
}
