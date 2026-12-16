package sigpack

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func BuildManifest(dir, version, minimumScannerVersion string) (Manifest, []byte, error) {
	createdAt := time.Now().UTC()
	if epoch := os.Getenv("SOURCE_DATE_EPOCH"); epoch != "" {
		seconds, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil || seconds < 0 {
			return Manifest{}, nil, fmt.Errorf("invalid SOURCE_DATE_EPOCH %q", epoch)
		}
		createdAt = time.Unix(seconds, 0).UTC()
	}
	manifest := Manifest{
		SchemaVersion: 1, PackVersion: strings.TrimSpace(version),
		CreatedAt: createdAt, MinimumScannerVer: minimumScannerVersion,
		Files: map[string]string{},
	}
	if manifest.PackVersion == "" {
		return manifest, nil, fmt.Errorf("pack version is required")
	}
	root := filepath.Join(dir, "tp")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return fmt.Errorf("sigpack content must be a regular file: %s", path)
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		sum, err := fileSHA256(path)
		if err != nil {
			return err
		}
		manifest.Files[filepath.ToSlash(rel)] = sum
		return nil
	})
	if err != nil {
		return manifest, nil, err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return manifest, nil, err
	}
	raw = append(raw, '\n')
	return manifest, raw, nil
}

func WriteManifest(dir string, raw []byte) error {
	return os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o600)
}

func SignManifest(dir string, privateKey ed25519.PrivateKey) error {
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key length")
	}
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, raw)) + "\n"
	return os.WriteFile(filepath.Join(dir, SignatureName), []byte(sig), 0o600)
}

func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func DecodePrivateKey(value string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be a base64 Ed25519 private key")
	}
	return ed25519.PrivateKey(b), nil
}
