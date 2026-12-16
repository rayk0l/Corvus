//go:build windows

package memscan

import (
	"context"
	"errors"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestRWXOnlyClassificationNeverClaimsMaliciousBehavior(t *testing.T) {
	tests := []struct {
		name           string
		process, path  string
		count          int
		total          uintptr
		large, trusted bool
		wantClass      core.EvidenceClass
		wantRisk       core.RiskLevel
	}{
		{name: "known JIT", process: "chrome.exe", path: `C:\Program Files\Google\Chrome\chrome.exe`, count: 12, total: 2 << 20, large: true, trusted: true, wantClass: core.EvidenceContext, wantRisk: core.RiskInfo},
		{name: "trusted installed software", process: "vendor.exe", path: `C:\Program Files\Vendor\vendor.exe`, count: 8, total: 128 << 10, trusted: true, wantClass: core.EvidenceContext, wantRisk: core.RiskInfo},
		{name: "unusual large region", process: "unknown.exe", path: `C:\Users\Example\unknown.exe`, count: 5, total: 2 << 20, large: true, wantClass: core.EvidenceAnomaly, wantRisk: core.RiskHigh},
		{name: "ordinary unexplained regions", process: "unknown.exe", path: `C:\Users\Example\unknown.exe`, count: 5, total: 64 << 10, wantClass: core.EvidenceAnomaly, wantRisk: core.RiskMedium},
		{name: "JIT lookalike in user path", process: "chrome.exe", path: `C:\Users\Example\chrome.exe`, count: 8, total: 128 << 10, wantClass: core.EvidenceAnomaly, wantRisk: core.RiskMedium},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyRWX(tt.process, tt.path, tt.count, tt.total, tt.large, tt.trusted)
			if got.class != tt.wantClass || got.risk != tt.wantRisk {
				t.Fatalf("classification=%s/%s, want %s/%s", got.class, got.risk, tt.wantClass, tt.wantRisk)
			}
			if got.class == core.EvidenceMaliciousBehavior {
				t.Fatal("RWX-only evidence must not claim malicious behavior")
			}
		})
	}
}

func TestMemoryScanHonorsCancellationBeforeSnapshotAndRegionWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Scan(ctx, &core.Config{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled scan error=%v", err)
	}
	if _, _, _, err := (&procHandle{}).rwxStats(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled region walk error=%v", err)
	}
}
