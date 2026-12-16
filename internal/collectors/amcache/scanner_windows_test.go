//go:build windows

package amcache

import (
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestToolFindingUsesArtifactProvenance(t *testing.T) {
	mui := toolFinding("MUICache", `C:\Tools\nmap.exe`, "network scanner", core.RiskHigh, "T1046")
	if mui.EvidenceClass != core.EvidenceContext || mui.Risk != core.RiskInfo {
		t.Fatalf("MUICache semantics=%s/%s, want CONTEXT/INFO", mui.EvidenceClass, mui.Risk)
	}
	text := strings.ToLower(mui.Title + " " + mui.Description)
	if strings.Contains(text, "attack tool evidence") || strings.Contains(text, "executed maliciously") || mui.MitreID != "" {
		t.Fatalf("MUICache overstates shell metadata association: %+v", mui)
	}

	userAssist := toolFinding("UserAssist", `C:\Tools\nmap.exe`, "network scanner", core.RiskHigh, "T1046")
	if userAssist.EvidenceClass != core.EvidenceAnomaly || userAssist.Confidence != 65 {
		t.Fatalf("UserAssist semantics=%s/%d, want ANOMALY/65", userAssist.EvidenceClass, userAssist.Confidence)
	}
}
