//go:build unix

// Unix certstore-lite: audit system PEM trust bundles for expired,
// weak-signature and non-baseline (rogue-CA) certificates via stdlib
// x509 — no cgo. The trusted baseline is sigpack/tp/trusted_roots.txt
// (Mozilla root fingerprints, refreshed by --update-iocs).
package certstore

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

// System trust bundle locations (Debian/RedHat style + OpenSSL app dir).
var certStoreDirs = []string{"/etc/ssl/certs", "/etc/openssl/certs"}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	certs := loadPEMCerts(certStoreDirs)
	trusted := collectorutil.LoadIOCFile(cfg.SigpackDir, filepath.Join("tp", "trusted_roots.txt"))
	fmt.Printf("  [i] %d certificates audited\n", len(certs))
	return auditCerts(certs, time.Now(), trusted), nil
}
