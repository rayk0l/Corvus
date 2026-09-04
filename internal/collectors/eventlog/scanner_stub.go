//go:build !windows && !linux && !darwin

package eventlog

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

// Scanner is a stub outside Windows. Future platform equivalents:
// journald tampering, auditd, last/wtmp brute force.
type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
