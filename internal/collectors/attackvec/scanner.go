package attackvec

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	var diskImages []string
	counted := 0
	var failures []error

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
			f.Remediation = "Verify the origin and inspect surrounding evidence if unexpected."
			return f
		}

		switch ext {
		case ".lnk":
			counted++
			file, err := os.Open(p)
			if err != nil {
				failures = append(failures, err)
				return
			}
			data, err := io.ReadAll(io.LimitReader(file, maxRead*2+1))
			file.Close()
			if err != nil || len(data) > maxRead*2 {
				failures = append(failures, fmt.Errorf("shortcut unreadable or over %d bytes: %s", maxRead*2, p))
				return
			}
			if tok, bad := lnkSuspicious(data); bad {
				findings = append(findings, mk(core.RiskHigh,
					fmt.Sprintf("Suspicious shortcut command pattern: %s", d.Name()),
					fmt.Sprintf("Shortcut bytes reference the combined behavior '%s'. This does not establish execution.", tok),
					"T1204.002", 80))
			}
		case ".iso", ".img", ".vhd", ".vhdx":
			counted++
			diskImages = append(diskImages, p)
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
				f.EvidenceClass = core.EvidenceContext
				f.MitreID = ""
			} else {
				f.EvidenceClass = core.EvidenceAnomaly
			}
			seenChm[key] = true
			findings = append(findings, f)
		case ".xll":
			counted++
			f := mk(core.RiskHigh,
				fmt.Sprintf("Excel add-in (XLL): %s", d.Name()),
				"XLL add-ins execute arbitrary code when loaded by Excel.",
				"T1137.006", 75)
			f.EvidenceClass = core.EvidenceAnomaly
			findings = append(findings, f)
		}
	}

	for _, dir := range scanDirsFor(cfg) {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			if err != nil {
				if p == dir && errors.Is(err, os.ErrNotExist) {
					return nil // Downloads/Desktop/Temp may not exist for a valid profile.
				}
				return err
			}
			if d == nil {
				return errors.New("directory entry unavailable")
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
		if err != nil {
			failures = append(failures, err)
		}
		if ctx.Err() != nil {
			break
		}
	}
	if len(diskImages) > 0 {
		findings = append(findings, diskImageFinding(diskImages))
	}
	fmt.Printf("  [i] %d artefact(s) reviewed\n", counted)
	return findings, errors.Join(append(failures, ctx.Err())...)
}
