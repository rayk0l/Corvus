//go:build windows

package usb

import (
	"context"
	"fmt"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	var out []core.Finding

	devices := enumerateUSBDevices()

	// ---- Check 1: known BadUSB hardware ----
	for _, d := range devices {
		desc, bad := MatchBadUSB(d.Vid, d.Pid)
		if !bad {
			continue
		}
		out = append(out, badUSBFinding(d, desc))
	}

	// ---- Check 2: storage device history summary ----
	if n := countStorageDevices(); n > 0 {
		sample := storageFriendlyNames(8)
		risk := core.RiskInfo
		title := fmt.Sprintf("USB storage history: %d device(s)", n)
		if n > 5 {
			title += " (heavy usage)"
		}
		f := core.NewFinding(moduleName, risk, title,
			fmt.Sprintf("%d USB storage devices have been connected historically. "+
				"Verify all of them are accounted for.", n))
		f.Confidence = 50
		f.Details = map[string]any{
			"count":  n,
			"sample": sample,
		}
		f.MitreID = "T1091"
		f.Remediation = "Review USB storage usage policy if unexpected devices appear."
		out = append(out, f)
	}

	return out, nil
}
