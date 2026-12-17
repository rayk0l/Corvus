//go:build windows

package amcache

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestToolFindingUsesArtifactProvenance(t *testing.T) {
	mui := toolFinding("MUICache", `C:\Tools\nmap.exe`, "network scanner", core.RiskHigh, "T1046", artifactLocator{})
	if mui.EvidenceClass != core.EvidenceContext || mui.Risk != core.RiskInfo {
		t.Fatalf("MUICache semantics=%s/%s, want CONTEXT/INFO", mui.EvidenceClass, mui.Risk)
	}
	text := strings.ToLower(mui.Title + " " + mui.Description)
	if strings.Contains(text, "attack tool evidence") || strings.Contains(text, "executed maliciously") || mui.MitreID != "" {
		t.Fatalf("MUICache overstates shell metadata association: %+v", mui)
	}

	userAssist := toolFinding("UserAssist", `C:\Tools\nmap.exe`, "network scanner", core.RiskHigh, "T1046", artifactLocator{})
	if userAssist.EvidenceClass != core.EvidenceAnomaly || userAssist.Confidence != 65 {
		t.Fatalf("UserAssist semantics=%s/%d, want ANOMALY/65", userAssist.EvidenceClass, userAssist.Confidence)
	}
}

func TestToolFindingCarriesRegistryLocator(t *testing.T) {
	when := time.Date(2026, 11, 3, 8, 30, 0, 0, time.UTC)
	f := toolFinding("BAM", `C:\Tools\nmap.exe`, "network scanner", core.RiskHigh, "T1046", artifactLocator{
		RegistryKey:  `HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-1`,
		ValueName:    `\Device\HarddiskVolume3\Tools\nmap.exe`,
		SID:          "S-1-5-21-1",
		BAMTimestamp: &when,
	})
	if !f.HasSourceLocator() {
		t.Fatal("registry locator not recognised")
	}
	if f.Details["registry_key"] == "" || f.Details["value_name"] == "" || f.Details["sid"] != "S-1-5-21-1" {
		t.Fatalf("locator details = %+v", f.Details)
	}
	if f.Details["bam_timestamp"] != "2026-11-03T08:30:00Z" || f.Details["bam_timestamp_semantics"] == "" {
		t.Fatalf("bam timestamp = %v / %v", f.Details["bam_timestamp"], f.Details["bam_timestamp_semantics"])
	}
	if _, present := f.Details["hive_file"]; present {
		t.Fatal("hive_file must be absent for a live HKLM value")
	}
}

func TestBAMFiletimeDecodesAndRejectsImplausibleValues(t *testing.T) {
	want := time.Date(2026, 11, 3, 8, 30, 0, 0, time.UTC)
	ticks := uint64(want.Unix()+11644473600) * 10_000_000
	data := make([]byte, 24)
	binary.LittleEndian.PutUint64(data, ticks)
	if got := bamFiletime(data); got == nil || !got.Equal(want) {
		t.Fatalf("decoded = %v, want %v", got, want)
	}
	for name, raw := range map[string][]byte{
		"short":  {1, 2, 3},
		"zero":   make([]byte, 8),
		"future": func() []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, ^uint64(0)>>1); return b }(),
	} {
		if got := bamFiletime(raw); got != nil {
			t.Fatalf("%s value decoded to %v", name, got)
		}
	}
}
