//go:build windows

// Package amcache reads execution-history artefacts: UserAssist
// (ROT13 GUI history), BAM/DAM (recent executions) and MUICache.
package amcache

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "amcache_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func toolFinding(source, path, desc string, risk core.RiskLevel, mitre string) core.Finding {
	f := core.NewFinding(moduleName, risk,
		fmt.Sprintf("Attack tool evidence (%s): %s", source, filepath.Base(path)),
		fmt.Sprintf("%s. Evidence in %s registry artefact.", desc, source))
	f.Confidence = 75
	f.Details = map[string]any{"source": source, "path": path}
	f.MitreID = mitre
	f.Remediation = "Investigate the tool's execution context."
	return f
}

// scanUserAssist decodes ROT13 Count entries under UserAssist\<GUID>\Count.
func scanUserAssist(out *[]core.Finding) {
	base := `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	guids := func() []string {
		k, e := registry.OpenKey(registry.CURRENT_USER, base, registry.ENUMERATE_SUB_KEYS)
		if e != nil {
			return nil
		}
		defer k.Close()
		n, _ := k.ReadSubKeyNames(-1)
		return n
	}()
	for _, guid := range guids {
		countPath := base + `\` + guid + `\Count`
		k, e := registry.OpenKey(registry.CURRENT_USER, countPath,
			registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if e != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		k.Close()
		for _, encoded := range names {
			decoded := collectorutil.ROT13(encoded)
			lower := strings.ToLower(decoded)
			if !strings.HasSuffix(lower, ".exe") {
				continue
			}
			if hit, found := collectorutil.MatchSuspiciousTool(
				strings.ToLower(filepath.Base(decoded))); found {
				*out = append(*out, toolFinding("UserAssist", decoded, hit.Desc,
					hit.Risk, hit.MitreID))
			}
		}
	}
}

// scanBAMDAM walks BAM/DAM UserSettings; values are binary blobs with an
// embedded UTF-16LE executable path (offset 24).
func scanBAMDAM(out *[]core.Finding) {
	for _, svc := range []string{"bam", "dam"} {
		base := `SYSTEM\CurrentControlSet\Services\` + svc + `\State\UserSettings`
		sids := func() []string {
			k, e := registry.OpenKey(registry.LOCAL_MACHINE, base,
				registry.ENUMERATE_SUB_KEYS)
			if e != nil {
				return nil
			}
			defer k.Close()
			n, _ := k.ReadSubKeyNames(-1)
			return n
		}()
		for _, sid := range sids {
			k, e := registry.OpenKey(registry.LOCAL_MACHINE, base+`\`+sid,
				registry.QUERY_VALUE)
			if e != nil {
				continue
			}
			names, _ := k.ReadValueNames(-1)
			for _, vn := range names {
				data, _, err := k.GetBinaryValue(vn)
				if err != nil || len(data) < 30 {
					continue
				}
				tail := data[24:]
				var runes []uint16
				for i := 0; i+1 < len(tail); i += 2 {
					r := uint16(tail[i]) | uint16(tail[i+1])<<8
					if r == 0 {
						break
					}
					runes = append(runes, r)
				}
				path := strings.TrimSpace(utf16ToString(runes))
				if !strings.HasSuffix(strings.ToLower(path), ".exe") {
					continue
				}
				if hit, found := collectorutil.MatchSuspiciousTool(
					strings.ToLower(filepath.Base(path))); found {
					*out = append(*out, toolFinding(strings.ToUpper(svc), path,
						hit.Desc, hit.Risk, hit.MitreID))
				}
			}
			k.Close()
		}
	}
}

func utf16ToString(u []uint16) string {
	out := make([]rune, 0, len(u))
	for _, v := range u {
		out = append(out, rune(v))
	}
	return string(out)
}

// scanMUICache reads plain-string value names under MuiCache.
func scanMUICache(out *[]core.Finding) {
	const mui = `SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`
	k, err := registry.OpenKey(registry.CURRENT_USER, mui, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, n := range names {
		lower := strings.ToLower(n)
		if !strings.HasSuffix(lower, ".exe") &&
			!strings.HasSuffix(lower, ".exe.friendlyappname") {
			continue
		}
		clean := strings.TrimSuffix(n, ".FriendlyAppName")
		if hit, found := collectorutil.MatchSuspiciousTool(
			strings.ToLower(filepath.Base(clean))); found {
			*out = append(*out, toolFinding("MUICache", clean, hit.Desc,
				hit.Risk, hit.MitreID))
		}
	}
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	scanUserAssist(&findings)
	scanBAMDAM(&findings)
	scanMUICache(&findings)
	fmt.Printf("  [i] %d execution-artefact finding(s)\n", len(findings))
	return findings, nil
}
