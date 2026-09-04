//go:build !windows && !linux

// Package vuln: stub outside Windows and Linux. Future: apk inventory
// and a macOS package source against the same CVE database.
package vuln

import (
	"context"
	"fmt"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }
func (s *Scanner) Name() string {
	return "vulnerability_scanner"
}
func (s *Scanner) Heavy() bool { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	return nil, fmt.Errorf("%w: vulnerability engine is being rebuilt", core.ErrDisabled)
}
