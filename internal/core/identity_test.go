package core

import (
	"encoding/json"
	"testing"
	"time"
)

func identityFinding(pid int32, start, observed *time.Time) Finding {
	f := NewFinding("test_scanner", RiskInfo, "identity", "test identity")
	if pid > 0 {
		f.ProcessID = &pid
	}
	f.ProcessStartTime = start
	f.ObservedAt = observed
	return f
}

func TestProcessLinkageBetweenFindings(t *testing.T) {
	startA := time.Date(2026, 9, 8, 10, 0, 0, 123000000, time.UTC)
	startB := startA.Add(time.Second)
	observed := startB.Add(time.Minute)

	tests := []struct {
		name string
		a    Finding
		b    Finding
		want ProcessLinkage
	}{
		{name: "same PID and start time", a: identityFinding(42, &startA, &observed), b: identityFinding(42, &startA, &observed), want: ProcessLinked},
		{name: "different PID", a: identityFinding(42, &startA, &observed), b: identityFinding(43, &startA, &observed), want: ProcessNotLinked},
		{name: "PID reuse has different start time", a: identityFinding(42, &startA, &observed), b: identityFinding(42, &startB, &observed), want: ProcessNotLinked},
		{name: "PID only", a: identityFinding(42, nil, &observed), b: identityFinding(42, &startA, &observed), want: ProcessLinkageIndeterminate},
		{name: "basename only", a: Finding{ProcessName: "same.exe"}, b: Finding{ProcessName: "same.exe"}, want: ProcessLinkageIndeterminate},
		{name: "missing observation time", a: identityFinding(42, &startA, nil), b: identityFinding(42, &startA, &observed), want: ProcessLinkageIndeterminate},
		{name: "start after observation", a: identityFinding(42, &startB, &startA), b: identityFinding(42, &startB, &observed), want: ProcessNotLinked},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ProcessLinkageBetween(tt.a, tt.b); got != tt.want {
				t.Fatalf("ProcessLinkageBetween() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestFindingsKnownDependent(t *testing.T) {
	start := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	observed := start.Add(time.Minute)

	a := identityFinding(42, &start, &observed)
	b := identityFinding(42, &start, &observed)
	if FindingsKnownDependent(a, b) {
		t.Fatal("shared process identity was promoted to proven evidence dependence")
	}

	a = Finding{RawObservationID: "process:000001"}
	b = Finding{RawObservationID: "process:000001"}
	if !FindingsKnownDependent(a, b) {
		t.Fatal("findings from the same raw observation were treated as independent")
	}

	b.RawObservationID = "network:000001"
	if FindingsKnownDependent(a, b) {
		t.Fatal("unlinked raw observations were marked dependent")
	}
}

func TestFindingIdentityValidationFailsClosed(t *testing.T) {
	start := time.Date(2026, 9, 8, 10, 0, 0, 0, time.UTC)
	observedBeforeStart := start.Add(-time.Second)
	zeroPID := int32(0)

	tests := []struct {
		name string
		edit func(*Finding)
	}{
		{name: "start without PID", edit: func(f *Finding) { f.ProcessStartTime = &start }},
		{name: "non-positive PID", edit: func(f *Finding) { f.ProcessID = &zeroPID }},
		{name: "process starts after observation", edit: func(f *Finding) {
			pid := int32(42)
			f.ProcessID, f.ProcessStartTime, f.ObservedAt = &pid, &start, &observedBeforeStart
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := NewFinding("test_scanner", RiskInfo, "identity", "test identity")
			tt.edit(&f)
			if err := f.Validate(); err == nil {
				t.Fatal("invalid identity passed validation")
			}
		})
	}
}

func TestFindingIdentityJSONUsesTypedOptionalFields(t *testing.T) {
	pid := int32(4242)
	start := time.Date(2023, 11, 14, 22, 13, 20, 123000000, time.UTC)
	observed := start.Add(time.Minute)
	f := NewFinding("process_scanner", RiskInfo, "identity", "test identity")
	f.ProcessID = &pid
	f.ProcessStartTime = &start
	f.ProcessName = "agent.exe"
	f.ExecutablePath = `C:\Program Files\Agent\agent.exe`
	f.ObservedAt = &observed
	f.RawObservationID = "process:000001"
	f.ProcessMetadataUnavailable = []string{"executable_path"}

	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["process_id"] != float64(4242) || got["process_start_time"] != "2023-11-14T22:13:20.123Z" ||
		got["observed_at"] != "2023-11-14T22:14:20.123Z" || got["raw_observation_id"] != "process:000001" {
		t.Fatalf("serialized identity fields are wrong: %s", raw)
	}

	empty := NewFinding("process_scanner", RiskInfo, "empty", "no identity")
	raw, err = json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) == "" {
		t.Fatal("empty finding did not serialize")
	}
	var absent map[string]any
	if err := json.Unmarshal(raw, &absent); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"process_id", "process_start_time", "process_name", "executable_path", "observed_at", "raw_observation_id", "process_metadata_unavailable", "pid_hint"} {
		if _, present := absent[key]; present {
			t.Errorf("optional field %q serialized without evidence: %s", key, raw)
		}
	}
}
