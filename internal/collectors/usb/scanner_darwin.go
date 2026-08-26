//go:build darwin

// macOS USB scan via ioreg (read-only exec, silent degrade).
package usb

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, "ioreg", "-p", "IOUSB", "-l").Output()
	if err != nil {
		return nil, nil // best effort: no ioreg / timeout -> nothing to say
	}

	devices := parseIORegUSB(out)
	fmt.Printf("  [i] %d USB device(s) enumerated via ioreg\n", len(devices))

	var findings []core.Finding
	for _, d := range devices {
		if desc, bad := MatchBadUSB(d.Vid, d.Pid); bad {
			findings = append(findings, badUSBFinding(d, desc))
		}
	}
	return findings, nil
}
