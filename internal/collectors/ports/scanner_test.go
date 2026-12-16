package ports

import (
	"strings"
	"testing"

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
