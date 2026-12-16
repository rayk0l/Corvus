// Command sigpack builds, signs, and verifies Corvus content packs.
// Private keys are supplied from outside the repository.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	contents "github.com/rayk0l/corvus/internal/sigpack"
)

func main() {
	dir := flag.String("dir", "sigpack", "content pack directory")
	version := flag.String("version", "", "pack version for manifest generation")
	minimum := flag.String("minimum-scanner", "dev", "minimum compatible scanner version")
	signingKey := flag.String("signing-key", "", "path to base64 Ed25519 private key")
	publicKey := flag.String("public-key", "", "hex/base64 Ed25519 public key for verification")
	keygenDir := flag.String("keygen-dir", "", "generate a key pair into this directory")
	verify := flag.Bool("verify", false, "verify an existing signed pack")
	scannerVersion := flag.String("scanner-version", "dev", "scanner version used for compatibility verification")
	flag.Parse()

	if *keygenDir != "" {
		pub, priv, err := contents.GenerateKeyPair()
		must(err)
		must(os.MkdirAll(*keygenDir, 0o700))
		must(os.WriteFile(filepath.Join(*keygenDir, "sigpack-private.key"),
			[]byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600))
		must(os.WriteFile(filepath.Join(*keygenDir, "sigpack-public.key"),
			[]byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644))
		fmt.Println("key pair generated; keep sigpack-private.key outside the repository")
		return
	}

	if *verify {
		pub, err := contents.ParsePublicKey(*publicKey)
		must(err)
		// Supplying a public key opts into release-grade signature
		// verification. Without one this command still validates every file
		// hash, which is useful while developing an unsigned content pack.
		info, err := contents.Verify(*dir, pub, strings.TrimSpace(*publicKey) != "", *scannerVersion)
		must(err)
		fmt.Printf("verified %s: %d files (signature=%t)\n",
			info.Version, info.FilesVerified, info.SignatureValid)
		return
	}

	_, raw, err := contents.BuildManifest(*dir, *version, *minimum)
	must(err)
	must(contents.WriteManifest(*dir, raw))
	if *signingKey != "" {
		encoded, err := os.ReadFile(*signingKey)
		must(err)
		priv, err := contents.DecodePrivateKey(string(encoded))
		must(err)
		must(contents.SignManifest(*dir, priv))
	}
	fmt.Printf("manifest written: %s (%d bytes)\n", filepath.Join(*dir, contents.ManifestName), len(raw))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "sigpack:", err)
		os.Exit(1)
	}
}
