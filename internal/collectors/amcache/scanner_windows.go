//go:build windows

// Package amcache reads execution-history artefacts: UserAssist
// (ROT13 GUI history), BAM/DAM (recent executions) and MUICache.
package amcache

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/profiles"
)

const moduleName = "amcache_scanner"

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

// artifactLocator points at the registry value a tool-name reference was read
// from, so a responder can open the same value.
type artifactLocator struct {
	RegistryKey string // full key, rooted at HKCU, HKU\<SID> or HKLM
	ValueName   string
	SID         string
	HiveFile    string // NTUSER.DAT path when the hive was parsed offline
	// BAMTimestamp is the leading 64-bit FILETIME of a BAM/DAM value. The
	// layout is community-documented, not published by Microsoft.
	BAMTimestamp *time.Time
}

func (loc artifactLocator) apply(details map[string]any) {
	if loc.RegistryKey != "" {
		details[core.LocatorRegistryKey] = loc.RegistryKey
	}
	if loc.ValueName != "" {
		details["value_name"] = loc.ValueName
	}
	if loc.SID != "" {
		details["sid"] = loc.SID
	}
	if loc.HiveFile != "" {
		details["hive_file"] = loc.HiveFile
	}
	if loc.BAMTimestamp != nil {
		details["bam_timestamp"] = loc.BAMTimestamp.UTC().Format(time.RFC3339)
		details["bam_timestamp_semantics"] = "leading FILETIME of the BAM/DAM value; community-documented layout, commonly read as last execution time"
	}
}

// bamFiletime decodes the leading little-endian FILETIME of a BAM/DAM value.
// Zero or implausible values return nil rather than an invented time.
func bamFiletime(data []byte) *time.Time {
	if len(data) < 8 {
		return nil
	}
	ticks := binary.LittleEndian.Uint64(data[:8])
	if ticks == 0 {
		return nil
	}
	const ticksPerSecond = 10_000_000
	const epochDelta = 11644473600 // seconds between 1601-01-01 and 1970-01-01
	seconds := int64(ticks/ticksPerSecond) - epochDelta
	if seconds <= 0 {
		return nil
	}
	when := time.Unix(seconds, int64(ticks%ticksPerSecond)*100).UTC()
	if when.Year() < 2000 || when.After(time.Now().Add(24*time.Hour)) {
		return nil
	}
	return &when
}

func toolFinding(source, path, desc string, risk core.RiskLevel, mitre string, loc artifactLocator) core.Finding {
	if source == "MUICache" {
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Tool-name reference (MUICache): %s", filepath.Base(path)),
			fmt.Sprintf("%s. MUICache records a shell metadata association and does not establish execution.", desc))
		f.EvidenceClass = core.EvidenceContext
		f.Confidence = 40
		f.Details = map[string]any{"source": source, "path": path}
		loc.apply(f.Details)
		f.MitreID = ""
		f.Remediation = "Confirm whether the referenced tool is expected; seek independent execution evidence if relevant."
		return f
	}
	f := core.NewFinding(moduleName, risk,
		fmt.Sprintf("Tool-name history reference (%s): %s", source, filepath.Base(path)),
		fmt.Sprintf("%s. The %s registry artifact can support execution history but does not establish malicious use.", desc, source))
	f.EvidenceClass = core.EvidenceAnomaly
	f.Confidence = 65
	f.Details = map[string]any{"source": source, "path": path}
	loc.apply(f.Details)
	f.MitreID = mitre
	f.Remediation = "Review the tool's provenance and surrounding activity for suspicious context."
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
					hit.Risk, hit.MitreID, artifactLocator{RegistryKey: `HKCU\` + countPath, ValueName: encoded}))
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
						hit.Desc, hit.Risk, hit.MitreID, artifactLocator{
							RegistryKey:  `HKLM\` + base + `\` + sid,
							ValueName:    vn,
							SID:          sid,
							BAMTimestamp: bamFiletime(data),
						}))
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
				hit.Risk, hit.MitreID, artifactLocator{RegistryKey: `HKCU\` + mui, ValueName: n}))
		}
	}
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	var failures []error
	if cfg != nil && len(cfg.UserProfiles) > 0 {
		for _, profile := range cfg.UserProfiles {
			if ctx.Err() != nil {
				return findings, ctx.Err()
			}
			if profile.NotPresent {
				continue
			}
			hive, err := profiles.OpenHive(profile)
			if err != nil {
				failures = append(failures, fmt.Errorf("user hive %s: %w", profile.SID, err))
				continue
			}
			if err := scanProfileHive(hive, &findings); err != nil {
				failures = append(failures, fmt.Errorf("user hive %s: %w", profile.SID, err))
			}
			hive.Close()
		}
	} else {
		scanUserAssist(&findings)
		scanMUICache(&findings)
	}
	scanBAMDAM(&findings)
	fmt.Printf("  [i] %d execution-artefact finding(s)\n", len(findings))
	if len(failures) > 0 {
		return findings, core.NewPartialCoverageError(false, "execution artefact sources unavailable: %v", errors.Join(failures...))
	}
	return findings, nil
}

func scanProfileHive(hive *profiles.Hive, out *[]core.Finding) error {
	base := `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
	guids, err := hive.Subkeys(base)
	if err != nil {
		return err
	}
	for _, guid := range guids {
		values, err := hive.ValueNames(base + `\` + guid + `\Count`)
		if err != nil {
			return err
		}
		for _, value := range values {
			decoded := collectorutil.ROT13(value)
			if !strings.HasSuffix(strings.ToLower(decoded), ".exe") {
				continue
			}
			if hit, found := collectorutil.MatchSuspiciousTool(strings.ToLower(filepath.Base(decoded))); found {
				*out = append(*out, toolFinding("UserAssist", decoded, hit.Desc, hit.Risk, hit.MitreID,
					hiveLocator(hive, base+`\`+guid+`\Count`, value)))
			}
		}
	}
	const muiKey = `SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache`
	values, err := hive.ValueNames(muiKey)
	if err != nil {
		return err
	}
	for _, value := range values {
		name := strings.TrimSuffix(value, ".FriendlyAppName")
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			continue
		}
		if hit, found := collectorutil.MatchSuspiciousTool(strings.ToLower(filepath.Base(name))); found {
			*out = append(*out, toolFinding("MUICache", name, hit.Desc, hit.Risk, hit.MitreID,
				hiveLocator(hive, muiKey, value)))
		}
	}
	return nil
}

// hiveLocator names a value in a per-user hive by its logical HKU\<SID> key,
// plus the NTUSER.DAT file when the hive was parsed offline.
func hiveLocator(hive *profiles.Hive, key, value string) artifactLocator {
	return artifactLocator{
		RegistryKey: `HKU\` + hive.SID() + `\` + key,
		ValueName:   value,
		SID:         hive.SID(),
		HiveFile:    hive.OfflinePath(),
	}
}
