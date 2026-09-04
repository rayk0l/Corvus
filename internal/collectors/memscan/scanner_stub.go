//go:build !windows && !linux

// Package memscan: stub on this platform. Future: task_for_pid +
// vm_region RWX audit on macOS.
// Darwin stays stubbed: task_for_pid needs entitlements/SIP exceptions — hostile to scan-and-leave.
package memscan

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "memory_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
