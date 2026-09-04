//go:build !windows

// Package dns: stub outside Windows. Future: parse systemd-resolved
// statistics, /etc/resolv.conf oddities, unbound logs.
package dns

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "dns_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
