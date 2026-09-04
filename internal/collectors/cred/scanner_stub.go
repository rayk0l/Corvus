//go:build !windows && !linux && !darwin

// Package cred: stub on platforms without a native collector. Unix
// coverage lives in scanner_linux.go / scanner_darwin.go; future:
// BSD-specific checks.
package cred

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "credential_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
