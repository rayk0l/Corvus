// Package sigpack discovers and verifies Corvus content packs.
package sigpack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.sig"
)

type Manifest struct {
	SchemaVersion     int               `json:"schema_version"`
	PackVersion       string            `json:"pack_version"`
	CreatedAt         time.Time         `json:"created_at"`
	MinimumScannerVer string            `json:"minimum_scanner_version,omitempty"`
	Files             map[string]string `json:"files"`
}

type Info struct {
	Path              string    `json:"path"`
	Version           string    `json:"version"`
	CreatedAt         time.Time `json:"created_at,omitempty"`
	FilesVerified     int       `json:"files_verified"`
	IntegrityValid    bool      `json:"integrity_valid"`
	SignatureValid    bool      `json:"signature_valid"`
	SignatureRequired bool      `json:"signature_required"`
	Legacy            bool      `json:"legacy_unmanifested,omitempty"`
	Warnings          []string  `json:"warnings,omitempty"`
}

func (i Info) Ready() bool {
	return i.IntegrityValid && (!i.SignatureRequired || i.SignatureValid)
}

// Discover uses an explicit path when supplied, otherwise only the sigpack
// beside the executable. It intentionally does not trust the working directory.
func Discover(explicit, executable string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return validateDir(explicit)
	}
	if executable == "" {
		return "", errors.New("cannot locate executable for sigpack discovery")
	}
	return validateDir(filepath.Join(filepath.Dir(executable), "sigpack"))
}

func validateDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("sigpack %q: %w", abs, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("sigpack %q is not a directory", abs)
	}
	return abs, nil
}

// ParsePublicKey accepts raw hex or base64 so release systems can inject it
// through a linker variable without placing private material in the repository.
func ParsePublicKey(value string) (ed25519.PublicKey, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if b, err := hex.DecodeString(value); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("sigpack public key must be 32-byte hex or base64")
	}
	return ed25519.PublicKey(b), nil
}

func Verify(dir string, publicKey ed25519.PublicKey, requireSignature bool) (Info, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return Info{}, fmt.Errorf("resolve sigpack path: %w", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return Info{}, fmt.Errorf("resolve sigpack directory: %w", err)
	}
	info := Info{Path: root, SignatureRequired: requireSignature}
	raw, err := os.ReadFile(filepath.Join(root, ManifestName))
	if errors.Is(err, os.ErrNotExist) && !requireSignature {
		// Development compatibility only. Production release builds set
		// requireSignature=true and never accept this path.
		if _, statErr := os.Stat(filepath.Join(root, "tp")); statErr != nil {
			return info, fmt.Errorf("legacy sigpack has no tp directory: %w", statErr)
		}
		info.Version = "legacy-unmanifested"
		info.Legacy = true
		info.IntegrityValid = true
		info.Warnings = []string{"content pack has no manifest or signature; development mode only"}
		return info, nil
	}
	if err != nil {
		return info, fmt.Errorf("read sigpack manifest: %w", err)
	}

	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return info, fmt.Errorf("parse sigpack manifest: %w", err)
	}
	if manifest.SchemaVersion != 1 || manifest.PackVersion == "" || len(manifest.Files) == 0 {
		return info, errors.New("invalid sigpack manifest metadata")
	}
	info.Version = manifest.PackVersion
	info.CreatedAt = manifest.CreatedAt

	paths := make([]string, 0, len(manifest.Files))
	for rel := range manifest.Files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	declared := make(map[string]struct{}, len(paths))
	for _, rel := range paths {
		clean := filepath.Clean(filepath.FromSlash(rel))
		if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return info, fmt.Errorf("unsafe sigpack manifest path %q", rel)
		}
		normalized := filepath.ToSlash(clean)
		if !strings.HasPrefix(normalized, "tp/") {
			return info, fmt.Errorf("sigpack manifest path must be below tp/: %q", rel)
		}
		if _, duplicate := declared[normalized]; duplicate {
			return info, fmt.Errorf("duplicate normalized sigpack path %q", rel)
		}
		declared[normalized] = struct{}{}
		want := strings.ToLower(strings.TrimSpace(manifest.Files[rel]))
		if len(want) != sha256.Size*2 {
			return info, fmt.Errorf("invalid SHA-256 for %q", rel)
		}
		target := filepath.Join(root, clean)
		st, err := os.Lstat(target)
		if err != nil {
			return info, fmt.Errorf("inspect %q: %w", rel, err)
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return info, fmt.Errorf("sigpack entry %q is not a regular file", rel)
		}
		resolvedTarget, err := filepath.EvalSymlinks(target)
		if err != nil || !pathWithin(resolvedRoot, resolvedTarget) {
			return info, fmt.Errorf("sigpack entry %q resolves outside the pack", rel)
		}
		got, err := fileSHA256(target)
		if err != nil {
			return info, fmt.Errorf("verify %q: %w", rel, err)
		}
		if got != want {
			return info, fmt.Errorf("sigpack hash mismatch for %q", rel)
		}
		info.FilesVerified++
	}

	// A closed manifest is essential: otherwise an attacker could inject an
	// extra IOC or YARA file that the scanner consumes even though every
	// declared hash still verifies successfully.
	err = filepath.WalkDir(filepath.Join(root, "tp"), func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("sigpack contains symbolic link %q", path)
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("sigpack contains non-regular entry %q", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if _, ok := declared[filepath.ToSlash(rel)]; !ok {
			return fmt.Errorf("unmanifested sigpack content %q", filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return info, err
	}
	info.IntegrityValid = true

	sigRaw, sigErr := os.ReadFile(filepath.Join(root, SignatureName))
	if sigErr == nil && len(publicKey) == ed25519.PublicKeySize {
		sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigRaw)))
		if err != nil || !ed25519.Verify(publicKey, raw, sig) {
			return info, errors.New("invalid sigpack signature")
		}
		info.SignatureValid = true
	} else if requireSignature {
		if len(publicKey) == 0 {
			return info, errors.New("release requires a sigpack signature but no public key is configured")
		}
		return info, fmt.Errorf("read sigpack signature: %w", sigErr)
	} else {
		info.Warnings = append(info.Warnings, "content integrity verified but signature is not trusted")
	}
	return info, nil
}

func pathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
