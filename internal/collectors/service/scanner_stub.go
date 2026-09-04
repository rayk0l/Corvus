//go:build !windows && !linux && !darwin

// Package service: stub outside Windows/Linux/darwin (BSDs). Future:
// BSD init scripts; Linux uses the systemd unit audit, darwin the
// launchd audit.
package service

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "service_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
