//go:build !windows

// Package schedtask: stub outside Windows. Future: systemd timer units,
// cron enumeration (complements persistence collector).
package schedtask

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "scheduled_task_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
