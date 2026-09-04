//go:build !windows && !linux && !darwin

// Package secconfig: stub outside Windows and Linux. Future: systemd
// hardening, sysctl audit, sudoers, FileVault status.
package secconfig

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "security_config_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
