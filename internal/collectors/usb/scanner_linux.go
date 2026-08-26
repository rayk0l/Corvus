//go:build linux

// Linux USB scan: live device state via sysfs (read-only).
package usb

import (
	"context"
	"fmt"

	"github.com/rayk0l/corvus/internal/core"
)

const sysfsUSBRoot = "/sys/bus/usb/devices"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	var out []core.Finding

	devices := scanSysfsDir(sysfsUSBRoot)
	fmt.Printf("  [i] %d USB device(s) enumerated via sysfs\n", len(devices))

	// ---- Check 1: known BadUSB hardware ----
	for _, d := range devices {
		if desc, bad := MatchBadUSB(d.Vid, d.Pid); bad {
			out = append(out, badUSBFinding(d, desc))
		}
	}

	// ---- Check 2: storage devices connected right now (live state,
	//      NOT history like the Windows registry view) ----
	count := 0
	var sample []string
	for _, d := range devices {
		if d.Class != "08" {
			continue
		}
		count++
		if len(sample) < 8 {
			sample = append(sample, d.Friendly)
		}
	}
	if count > 0 {
		title := fmt.Sprintf("USB storage devices connected: %d", count)
		if count > 5 {
			title += " (heavy usage)"
		}
		f := core.NewFinding(moduleName, core.RiskInfo, title,
			fmt.Sprintf("%d USB mass-storage device(s) are currently connected. "+
				"Verify all of them are accounted for.", count))
		f.Confidence = 50
		f.Details = map[string]any{
			"count":  count,
			"sample": sample,
		}
		f.MitreID = "T1091"
		f.Remediation = "Review USB storage usage policy if unexpected devices appear."
		out = append(out, f)
	}

	return out, nil
}
