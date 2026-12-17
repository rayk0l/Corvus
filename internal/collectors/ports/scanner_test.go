package ports

import (
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

func TestPortTablesIntegrity(t *testing.T) {
	// A port must not be both high and medium risk, and never in the
	// legitimate skip list — classification must be unambiguous.
	for p := range highRiskPorts {
		if _, ok := mediumRiskPorts[p]; ok {
			t.Errorf("port %d classified as both HIGH and MEDIUM", p)
		}
		if _, ok := legitimatePorts[p]; ok {
			t.Errorf("port %d classified as both HIGH and LEGITIMATE", p)
		}
	}
	for p := range mediumRiskPorts {
		if _, ok := legitimatePorts[p]; ok {
			t.Errorf("port %d classified as both MEDIUM and LEGITIMATE", p)
		}
	}
}

func TestInterfaceCompliance(t *testing.T) {
	var _ interface {
		Name() string
		Heavy() bool
	}
}

func TestWideBind(t *testing.T) {
	for _, address := range []string{"", "0.0.0.0", "::", "[::]"} {
		if !wideBind(address) {
			t.Errorf("wideBind(%q) = false", address)
		}
	}
	for _, address := range []string{"127.0.0.1", "::1", "192.168.1.10"} {
		if wideBind(address) {
			t.Errorf("wideBind(%q) = true", address)
		}
	}
}

func TestWideBoundServiceDoesNotClaimExternalReachability(t *testing.T) {
	f := wideBoundServiceFinding("SMB", "0.0.0.0:445", map[string]any{"port": 445})
	if f.EvidenceClass != core.EvidenceExposure {
		t.Fatalf("evidence class=%s want EXPOSURE", f.EvidenceClass)
	}
	text := strings.ToLower(f.Title + " " + f.Description)
	if strings.Contains(text, "externally exposed") || strings.Contains(text, "internet-reachable") {
		t.Fatalf("wide bind overstates reachability: %s", text)
	}
	remediation := strings.ToLower(f.Remediation)
	if strings.Contains(remediation, "restrict") || strings.Contains(remediation, "block") {
		t.Fatalf("exposure-only finding recommends configuration mutation: %s", remediation)
	}
}

func TestAssociatedPortFindingDoesNotClaimBackdoorOrRecommendTermination(t *testing.T) {
	f := associatedPortFinding(4444, map[string]any{"port": 4444, "pid": int32(42)})
	if f.EvidenceClass != core.EvidenceContext {
		t.Fatalf("evidence class=%s want CONTEXT", f.EvidenceClass)
	}
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	for _, forbidden := range []string{"backdoor", "metasploit", "kill", "terminate", "block"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("port association contains %q: %s", forbidden, text)
		}
	}
}

func TestListenerObservationBindsProcessIdentityOnlyWhenStartPrecedesSnapshot(t *testing.T) {
	snapshot := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	observed := snapshot.Add(50 * time.Millisecond)
	before := snapshot.Add(-time.Hour)
	after := snapshot.Add(time.Second)

	bound := associatedPortFinding(4444, map[string]any{"port": 4444})
	stampListenerObservation(&bound, collectorutil.ProcInfo{PID: 42, Name: "svc.exe", Exe: `C:\svc.exe`, StartTime: &before},
		42, snapshot, observed, "port:000001")
	if bound.ProcessID == nil || *bound.ProcessID != 42 || bound.ProcessStartTime == nil || !bound.ProcessStartTime.Equal(before) ||
		bound.ExecutablePath != `C:\svc.exe` || bound.ObservedAt == nil || !bound.ObservedAt.Equal(observed) ||
		bound.RawObservationID != "port:000001" || len(bound.ProcessMetadataUnavailable) != 0 {
		t.Fatalf("bound listener = %+v", bound)
	}
	if err := bound.Validate(); err != nil {
		t.Fatal(err)
	}

	// A process that started after the snapshot may be a reused PID.
	reused := associatedPortFinding(4444, nil)
	stampListenerObservation(&reused, collectorutil.ProcInfo{PID: 42, Name: "other.exe", StartTime: &after},
		42, snapshot, observed, "port:000002")
	if reused.ProcessStartTime != nil || reused.ExecutablePath != "" || reused.ProcessName != "" ||
		len(reused.ProcessMetadataUnavailable) != 1 || reused.ProcessMetadataUnavailable[0] != "process_identity" {
		t.Fatalf("reused PID listener = %+v", reused)
	}

	noStart := associatedPortFinding(4444, nil)
	stampListenerObservation(&noStart, collectorutil.ProcInfo{PID: 42, Name: "svc.exe", ProcessMetadataUnavailable: []string{"process_start_time"}},
		42, snapshot, observed, "port:000003")
	if noStart.ProcessStartTime != nil || len(noStart.ProcessMetadataUnavailable) != 1 || noStart.ProcessMetadataUnavailable[0] != "process_start_time" {
		t.Fatalf("missing start time listener = %+v", noStart)
	}

	noPID := associatedPortFinding(4444, nil)
	stampListenerObservation(&noPID, collectorutil.ProcInfo{}, 0, snapshot, observed, "port:000004")
	if noPID.ProcessID != nil || noPID.Validate() != nil {
		t.Fatalf("pid 0 listener = %+v err=%v", noPID, noPID.Validate())
	}
}
