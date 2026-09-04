package core

type Verdict string

const (
	VerdictClean        Verdict = "CLEAN"
	VerdictSuspicious   Verdict = "SUSPICIOUS"
	VerdictCompromised  Verdict = "COMPROMISED"
	VerdictInconclusive Verdict = "INCONCLUSIVE"
)

type Assessment struct {
	Verdict  Verdict `json:"verdict"`
	Coverage float64 `json:"coverage_percent"`
	Complete bool    `json:"complete"`
}

// Assess computes verdict and coverage independently. Evidence always wins:
// an incomplete scan with a strong detection remains suspicious/compromised.
func Assess(results []Result, contentReady, timedOut bool) Assessment {
	required, earned := 0, 0.0
	complete := contentReady && !timedOut
	verdict := VerdictClean
	for _, r := range results {
		if r.Required && r.Status != StatusUnsupported {
			required++
			switch r.Status {
			case StatusSuccess:
				earned++
			case StatusPartial:
				earned += 0.5
				complete = false
			default:
				complete = false
			}
		}
		for _, f := range r.Findings {
			if f.Risk == RiskCritical && f.Confidence >= 90 {
				verdict = VerdictCompromised
				continue
			}
			if verdict != VerdictCompromised && f.Risk != RiskInfo {
				verdict = VerdictSuspicious
			}
		}
	}
	coverage := 100.0
	if required > 0 {
		coverage = earned / float64(required) * 100
	}
	if verdict == VerdictClean && !complete {
		verdict = VerdictInconclusive
	}
	return Assessment{Verdict: verdict, Coverage: coverage, Complete: complete}
}
