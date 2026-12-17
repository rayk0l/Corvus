package collectorutil

import (
	"reflect"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestStampProcessIdentity(t *testing.T) {
	observed := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	before, after := observed.Add(-time.Hour), observed.Add(time.Second)
	cases := []struct {
		name        string
		proc        ProcInfo
		pid         int32
		wantPID     bool
		wantStart   bool
		unavailable []string
	}{
		{"bound", ProcInfo{PID: 7, Name: "a", Exe: "/bin/a", StartTime: &before}, 7, true, true, nil},
		{"start after observation", ProcInfo{PID: 7, Name: "b", StartTime: &after}, 7, true, false, []string{"process_identity"}},
		{"different pid resolved", ProcInfo{PID: 8, StartTime: &before}, 7, true, false, []string{"process_identity"}},
		{"start unavailable", ProcInfo{PID: 7, ProcessMetadataUnavailable: []string{"process_start_time"}}, 7, true, false, []string{"process_start_time"}},
		{"no pid", ProcInfo{}, 0, false, false, []string{"process_identity"}},
	}
	for _, tc := range cases {
		f := core.NewFinding("memory_scanner", core.RiskMedium, "t", "d")
		f.EvidenceClass = core.EvidenceAnomaly
		f.ObservedAt = &observed
		StampProcessIdentity(&f, tc.proc, tc.pid, observed)
		if (f.ProcessID != nil) != tc.wantPID || (f.ProcessStartTime != nil) != tc.wantStart {
			t.Fatalf("%s: pid=%v start=%v", tc.name, f.ProcessID, f.ProcessStartTime)
		}
		if !tc.wantStart && (f.ProcessName != "" || f.ExecutablePath != "") {
			t.Fatalf("%s: unbound identity copied name/path: %+v", tc.name, f)
		}
		if !reflect.DeepEqual(f.ProcessMetadataUnavailable, tc.unavailable) {
			t.Fatalf("%s: unavailable = %v, want %v", tc.name, f.ProcessMetadataUnavailable, tc.unavailable)
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}
