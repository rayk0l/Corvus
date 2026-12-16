package filescan

import (
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

// TestInstallerPolicyMatrix pins the Layer-3 signature-aware risk
// policy as a pure decision matrix, including the revoked-certificate
// gating (review fix): a trusted-but-REVOKED binary must fall through
// to untrusted handling, and a trusted signed installer now yields an
// audit-parity INFO (conf 15) instead of silent suppression.
func TestInstallerPolicyMatrix(t *testing.T) {
	cases := []struct {
		name                    string
		trusted, revoked        bool
		isInstaller, heuristics bool
		wantConf                int
		wantShortcut            bool
	}{
		{"trusted installer -> parity info conf15", true, false, true, true, 15, true},
		{"trusted non-installer heuristics -> trace conf20", true, false, false, true, 20, true},
		{"untrusted installer -> consolidated conf30", false, false, true, true, 30, true},
		{"revoked-trusted installer falls to conf30 path", true, true, true, true, 30, true},
		{"revoked-trusted non-installer -> no shortcut", true, true, false, true, 0, false},
		{"no heuristics never shortcuts", true, false, true, false, 0, false},
		{"unsigned non-installer -> detailed heuristic path", false, false, false, true, 0, false},
		{"untrusted+revoked installer still conf30", false, true, true, true, 30, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conf, shortcut := installerPolicy(tc.trusted, tc.revoked, tc.isInstaller, tc.heuristics)
			if conf != tc.wantConf || shortcut != tc.wantShortcut {
				t.Errorf("installerPolicy(trusted=%v revoked=%v installer=%v heur=%v) = (%d,%v), want (%d,%v)",
					tc.trusted, tc.revoked, tc.isInstaller, tc.heuristics,
					conf, shortcut, tc.wantConf, tc.wantShortcut)
			}
		})
	}
}

func TestInstallerHeuristicShortcutsAreContext(t *testing.T) {
	for _, confidence := range []int{15, 20, 30} {
		if class := installerEvidenceClass(confidence); class != core.EvidenceContext {
			t.Errorf("confidence %d class=%s want CONTEXT", confidence, class)
		}
	}
}
