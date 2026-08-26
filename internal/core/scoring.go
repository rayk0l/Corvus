package core

// Port of legacy-python/src/scanner_core/models.py::calculate_risk_score.
//
// Rules (single source of truth — do NOT duplicate elsewhere):
//   - Score starts at 100, deductions subtract.
//   - Per-module deduction is capped: one noisy module cannot destroy
//     the score on its own (MODULE_CAP = 30).
//   - Result clamped to [0, 100]. 100 = clean, 0 = critically compromised.

const moduleCap = 30

// CalculateRiskScore computes the 0-100 endpoint risk score from findings.
func CalculateRiskScore(findings []Finding) int {
	perModule := make(map[string]int)
	for _, f := range findings {
		perModule[f.Module] += f.Risk.Deduction()
	}

	total := 0
	for _, d := range perModule {
		if d > moduleCap {
			d = moduleCap
		}
		total += d
	}

	score := 100 - total
	switch {
	case score < 0:
		return 0
	case score > 100:
		return 100
	}
	return score
}
