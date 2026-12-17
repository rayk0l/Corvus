// Package certstore audits certificate stores: Windows Root/AuthRoot
// via crypt32 plus rogue-CA checks, and Unix system PEM bundles via
// stdlib x509 (expired / weak-signature aggregates, no cgo).
package certstore

import (
	"crypto/sha1" // #nosec G505 -- certificate thumbprint identifier, not a security decision
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "certificate_store_scanner"

// weakSigAlgos mirrors the legacy weak-algorithm set via SigAlgo
// constants (MD5WithRSA covers RFC md5WithRSAEncryption).
var weakSigAlgos = map[x509.SignatureAlgorithm]bool{
	x509.MD5WithRSA:    true,
	x509.SHA1WithRSA:   true,
	x509.DSAWithSHA1:   true,
	x509.ECDSAWithSHA1: true,
}

const sampleCap = 8

// loadPEMCerts globs *.pem + *.crt in each dir and parses every
// CERTIFICATE block. Per-file/per-block errors are skipped silently.
func loadPEMCerts(dirs []string) []*x509.Certificate {
	var out []*x509.Certificate
	for _, dir := range dirs {
		for _, pattern := range []string{"*.pem", "*.crt"} {
			files, err := filepath.Glob(filepath.Join(dir, pattern))
			if err != nil {
				continue
			}
			for _, file := range files {
				data, err := os.ReadFile(file)
				if err != nil {
					continue
				}
				for {
					block, rest := pem.Decode(data)
					if block == nil {
						break
					}
					data = rest
					if block.Type != "CERTIFICATE" {
						continue
					}
					if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
						out = append(out, cert)
					}
				}
			}
		}
	}
	return out
}

// auditCerts aggregates validity, signature weakness and unknown-root
// checks into at most three findings (mirroring Sprint-7 semantics
// plus the rogue-CA baseline); nil when nothing found. An empty/nil
// trusted set disables the rogue-CA check — it never flags everything.
func auditCerts(certs []*x509.Certificate, now time.Time, trusted map[string]bool) []core.Finding {
	var expired, weak, rogue, rogueSHA256 []string
	for _, c := range certs {
		if (!c.NotAfter.IsZero() && c.NotAfter.Before(now)) ||
			(!c.NotBefore.IsZero() && c.NotBefore.After(now)) {
			expired = append(expired, c.Subject.String())
		}
		if weakSigAlgos[c.SignatureAlgorithm] {
			weak = append(weak, c.Subject.String())
		}
	}
	if len(trusted) > 0 {
		for _, c := range certs {
			if !c.IsCA {
				continue
			}
			fp := sha256.Sum256(c.Raw)
			if !trusted[hex.EncodeToString(fp[:])] {
				rogue = append(rogue, c.Subject.String())
				rogueSHA256 = append(rogueSHA256, hex.EncodeToString(fp[:]))
			}
		}
	}
	if len(expired) == 0 && len(weak) == 0 && len(rogue) == 0 {
		return nil
	}

	var findings []core.Finding
	if len(expired) > 0 {
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Certificate store: %d expired/not-yet-valid certificate(s)", len(expired)),
			fmt.Sprintf("%d certificate(s) in the system PEM bundles are outside their "+
				"validity window. Expired intermediates/roots are usually harmless leftovers.", len(expired)))
		f.Confidence = 70
		f.Details = map[string]any{"count": len(expired), "sample": cappedSample(expired)}
		findings = append(findings, f)
	}
	if len(weak) > 0 {
		f := core.NewFinding(moduleName, core.RiskMedium,
			fmt.Sprintf("Weak-algorithm certificates in store: %d", len(weak)),
			fmt.Sprintf("%d certificate(s) use MD5/SHA-1 signatures; modern TLS peers "+
				"will reject them during validation.", len(weak)))
		f.Confidence = 70
		f.Details = map[string]any{"count": len(weak), "sample": cappedSample(weak)}
		findings = append(findings, f)
	}
	if len(rogue) > 0 {
		f := core.NewFinding(moduleName, core.RiskMedium,
			fmt.Sprintf("Unknown root certificates in store: %d", len(rogue)),
			fmt.Sprintf("%d CA certificate(s) in the system trust bundles are not part of the "+
				"Mozilla root baseline. A corporate TLS-inspection proxy is a common benign cause, "+
				"but a root added without authorization would allow TLS interception (T1553.004). "+
				"Membership outside the baseline does not show who added it or why.",
				len(rogue)))
		f.Confidence = 60
		f.MitreID = "T1553.004"
		// Fingerprints align index-by-index with the subject sample so each
		// listed root can be found again in the bundle.
		f.Details = map[string]any{"count": len(rogue), "sample": cappedSample(rogue),
			"sample_sha256": cappedSample(rogueSHA256)}
		findings = append(findings, f)
	}
	return findings
}

func cappedSample(subjects []string) []string {
	if len(subjects) > sampleCap {
		return subjects[:sampleCap]
	}
	return subjects
}

// thumbprintOf is the uppercase hex SHA-1 of a DER certificate, the
// identifier Windows tools display. SHA-1 here is an identifier, not a
// security decision.
func thumbprintOf(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}
