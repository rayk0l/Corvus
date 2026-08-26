package core

import "testing"

func f(module string, risk RiskLevel) Finding {
	f := NewFinding(module, risk, "t", "d")
	f.Confidence = 50
	return f
}

// Golden values ported from legacy-python/tests/test_scoring.py semantics.
func TestCalculateRiskScore(t *testing.T) {
	tests := []struct {
		name     string
		findings []Finding
		want     int
	}{
		{"clean system", nil, 100},
		{"single info", []Finding{f("m", RiskInfo)}, 100}, // INFO = 0 deduction
		{"one critical", []Finding{f("m", RiskCritical)}, 85},
		{"one high", []Finding{f("m", RiskHigh)}, 92},
		{"one medium", []Finding{f("m", RiskMedium)}, 97},
		{
			"same module capped at -30",
			[]Finding{
				f("noisy", RiskCritical), f("noisy", RiskCritical), // -30 (capped, not -30+... )
			},
			70,
		},
		{
			"cap applies per module, not globally",
			[]Finding{
				f("a", RiskCritical), f("b", RiskCritical), f("c", RiskCritical),
				f("d", RiskCritical), // 4 x 15 = 60 across modules -> score 40
			},
			40,
		},
		{
			"mixed risks in one module cap",
			[]Finding{
				f("m", RiskCritical), f("m", RiskCritical), f("m", RiskMedium), // 33 -> capped 30
				f("other", RiskMedium),
			},
			67,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CalculateRiskScore(tc.findings); got != tc.want {
				t.Errorf("CalculateRiskScore() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRiskLevelStringRoundTrip(t *testing.T) {
	for _, lvl := range []RiskLevel{RiskCritical, RiskHigh, RiskMedium, RiskInfo} {
		parsed, err := ParseRiskLevel(lvl.String())
		if err != nil || parsed != lvl {
			t.Fatalf("round trip failed for %s: %v %v", lvl, parsed, err)
		}
	}
}

func TestParseRiskLevelInvalid(t *testing.T) {
	if _, err := ParseRiskLevel("banana"); err == nil {
		t.Fatal("expected error for invalid level")
	}
}

func TestDeductionValues(t *testing.T) {
	cases := map[RiskLevel]int{
		RiskCritical: 15,
		RiskHigh:     8,
		RiskMedium:   3,
		RiskInfo:     0,
	}
	for lvl, want := range cases {
		if got := lvl.Deduction(); got != want {
			t.Errorf("%s.Deduction() = %d, want %d", lvl, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	valid := NewFinding("mod", RiskHigh, "title", "desc")
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid, got %v", err)
	}

	bad := Finding{Module: "mod", Risk: RiskHigh, Title: "t", Confidence: 150}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected confidence range error")
	}
}
