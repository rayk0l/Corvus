package attackvec

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	seenChm := map[string]bool{}
	counted := 0

	handle := func(p string, d fs.DirEntry) {
		ext := strings.ToLower(filepath.Ext(d.Name()))
		staging := isStagingPath(p)
		mk := func(risk core.RiskLevel, title, desc, mitre string, conf int) core.Finding {
			f := core.NewFinding(moduleName, risk, title, desc)
			f.Confidence = conf
			f.Details = map[string]any{"path": p, "extension": ext}
			if staging {
				f.Details["staging_location"] = true
			}
			f.MitreID = mitre
			f.Remediation = "Verify the origin; delete if unexpected."
			return f
		}

		switch ext {
		case ".lnk":
			counted++
			data, err := os.ReadFile(p)
			if err != nil || len(data) > maxRead*2 {
				return
			}
			if tok, bad := lnkSuspicious(data); bad {
				findings = append(findings, mk(core.RiskHigh,
					fmt.Sprintf("Weaponised shortcut: %s", d.Name()),
					fmt.Sprintf("Shortcut payload references '%s'. Weaponised .lnk "+
						"files are a common initial-access vector.", tok),
					"T1204.002", 80))
			}
		case ".iso", ".img":
			counted++
			risk, conf := core.RiskMedium, 55
			if staging {
				risk, conf = core.RiskHigh, 70
			}
			findings = append(findings, mk(risk,
				fmt.Sprintf("Disk image file: %s", d.Name()),
				"Mounted images bypass Mark-of-the-Web; payloads inside run "+
					"without the usual browser warning.",
				"T1553.005", conf))
		case ".vhd", ".vhdx":
			counted++
			findings = append(findings, mk(core.RiskHigh,
				fmt.Sprintf("Virtual hard disk: %s", d.Name()),
				"VHD images can hide full filesystems from casual inspection.",
				"T1553.005", 70))
		case ".chm":
			counted++
			key := strings.ToLower(d.Name())
			if seenChm[key] {
				return // duplicate basename already reported (Sprint 7)
			}
			reason, docs := docsReason(p)
			risk, conf := core.RiskHigh, 65
			desc := "CHM files can execute embedded scripts and ActiveX controls."
			if docs {
				risk, conf = core.RiskInfo, 30
				desc += " Looks like bundled documentation: " + reason + "."
			}
			f := mk(risk, fmt.Sprintf("Compiled HTML Help: %s", d.Name()), desc,
				"T1218.001", conf)
			if docs {
				f.Details["fp_reason"] = reason
			}
			seenChm[key] = true
			findings = append(findings, f)
		case ".xll":
			counted++
			findings = append(findings, mk(core.RiskHigh,
				fmt.Sprintf("Excel add-in (XLL): %s", d.Name()),
				"XLL add-ins execute arbitrary code when loaded by Excel.",
				"T1137.006", 75))
		}
	}

	for _, dir := range scanDirs() {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			if err != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				name := strings.ToLower(d.Name())
				if name == "node_modules" || name == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			handle(p, d)
			return nil
		})
		if err == context.Canceled {
			break
		}
	}
	fmt.Printf("  [i] %d artefact(s) reviewed\n", counted)
	return findings, nil
}
