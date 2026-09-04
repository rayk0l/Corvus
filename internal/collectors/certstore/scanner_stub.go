//go:build !windows && !unix

// Package certstore: stub outside Windows/Unix. Windows scans Root and
// AuthRoot stores via crypt32; Unix audits system PEM bundles (see
// scanner_unix.go / pemaudit.go).
package certstore

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "certificate_store_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
