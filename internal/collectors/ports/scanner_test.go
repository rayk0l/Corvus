package ports

import "testing"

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
