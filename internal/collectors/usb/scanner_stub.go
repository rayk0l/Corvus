//go:build !windows && !linux && !darwin

package usb

import (
	"context"

	"github.com/rayk0l/corvus/internal/core"
)

// Scanner stub outside Windows/Linux/macOS (future: BSD).
type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "usb_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, core.ErrUnsupported
}
