//go:build darwin

package cred

import (
	"context"
	"os"
	"path/filepath"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := collectCommonUnixFindings()
	h := os.Getenv("HOME")
	if h != "" {
		kc := filepath.Join(h, "Library", "Keychains", "login.keychain-db")
		if _, err := os.Stat(kc); err == nil {
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Login keychain present",
				"Standard macOS login keychain detected; contents intentionally not accessed.")
			f.Confidence = 100
			f.Details = map[string]any{"path": kc}
			findings = append(findings, f)
		}
	}
	return findings, ctx.Err()
}
