package core

type Verdict string

const (
	VerdictNoIndicators       Verdict = "NO_INDICATORS_DETECTED"
	VerdictSuspiciousActivity Verdict = "SUSPICIOUS_ACTIVITY"
	VerdictLikelyCompromised  Verdict = "LIKELY_COMPROMISED"
	VerdictCompromised        Verdict = "COMPROMISED"
	VerdictLimitedVisibility  Verdict = "LIMITED_VISIBILITY"
	// VerdictInconclusive is accepted when reading historical reports.
	VerdictInconclusive Verdict = "INCONCLUSIVE"

	// Deprecated compatibility aliases. New code and documentation should use
	// the explicit assessment names above.
	VerdictClean      = VerdictNoIndicators
	VerdictSuspicious = VerdictSuspiciousActivity
)

type Assessment struct {
	Verdict  Verdict `json:"verdict"`
	Coverage float64 `json:"coverage_percent"`
	Complete bool    `json:"complete"`
}

func verdictRank(v Verdict) int {
	switch v {
	case VerdictCompromised:
		return 4
	case VerdictLikelyCompromised:
		return 3
	case VerdictSuspiciousActivity:
		return 2
	case VerdictNoIndicators:
		return 1
	default:
		return 0
	}
}

func strongerVerdict(a, b Verdict) Verdict {
	if verdictRank(b) > verdictRank(a) {
		return b
	}
	return a
}

// findingVerdict converts one finding into its maximum allowed threat
// assessment. Evidence class, risk, and confidence determine the result;
// collector or correlation origin grants no additional assessment authority.
func findingVerdict(f Finding) Verdict {
	if !f.EvidenceClass.AffectsThreatAssessment() ||
		(f.Risk == RiskInfo && f.EvidenceClass != EvidenceConfirmedIndicator) {
		return VerdictNoIndicators
	}

	switch f.EvidenceClass {
	case EvidenceConfirmedIndicator:
		if f.Risk == RiskCritical && f.Confidence >= 90 {
			return VerdictCompromised
		}
		if (f.Risk == RiskCritical || f.Risk == RiskHigh) && f.Confidence >= 80 {
			return VerdictLikelyCompromised
		}
		if f.Confidence >= 60 {
			return VerdictSuspiciousActivity
		}

	case EvidenceMaliciousBehavior:
		if f.Risk == RiskCritical && f.Confidence >= 90 {
			return VerdictLikelyCompromised
		}
		if f.Confidence >= 70 {
			return VerdictSuspiciousActivity
		}

	case EvidenceForensicTrace:
		if (f.Risk == RiskCritical || f.Risk == RiskHigh) && f.Confidence >= 75 {
			return VerdictSuspiciousActivity
		}
	}

	return VerdictNoIndicators
}

// Assess computes compromise assessment and coverage independently. Evidence
// always wins: an incomplete scan with strong evidence remains suspicious or
// compromised. Supporting observations (posture, exposure, context, anomaly)
// stay visible but cannot make an otherwise clean endpoint suspicious.
func Assess(results []Result, contentReady, timedOut bool) Assessment {
	required, earned := 0, 0.0
	complete := contentReady && !timedOut
	assessmentCoverageSufficient := complete
	verdict := VerdictNoIndicators

	for _, r := range results {
		if r.Required && r.Status != StatusUnsupported {
			required++
			switch r.Status {
			case StatusSuccess:
				earned++
			case StatusPartial:
				earned += 0.5
				complete = false
				if !r.AssessmentCoverageSufficient {
					assessmentCoverageSufficient = false
				}
			default:
				complete = false
				assessmentCoverageSufficient = false
			}
		}

		for _, f := range r.Findings {
			verdict = strongerVerdict(verdict, findingVerdict(f))
		}
	}

	coverage := 100.0
	if required > 0 {
		coverage = earned / float64(required) * 100
	}
	if verdict == VerdictNoIndicators && !assessmentCoverageSufficient {
		verdict = VerdictLimitedVisibility
	}
	return Assessment{Verdict: verdict, Coverage: coverage, Complete: complete}
}
