package core

import (
	"fmt"
)

// Cross-module correlation engine. Each rule fires only when all of its
// conditions match across different collectors.

type cond struct {
	Module        string
	Kind          string
	EvidenceClass EvidenceClass
	ConfidenceMin int
}

type correlationRule struct {
	Name          string
	Kind          string
	Description   string
	Risk          RiskLevel
	EvidenceClass EvidenceClass
	Conds         []cond
}

// correlationRules is intentionally empty.
//
// The two host-level rules that used to live here (System log clear +
// disabled security control; System log clear + confirmed file indicator)
// required the log-clear finding to be MALICIOUS_BEHAVIOR, while its producer
// emits ANOMALY, so they never fired in production. They were removed instead
// of re-enabled because neither meets the correlation contract (AGENTS.md):
//
//   - no shared entity links the inputs; they only co-occur on one host;
//   - no time relationship exists: a posture setting and a hash match carry no
//     event time comparable with the log-clear record;
//   - the benign combination is common (maintenance log clears on hosts
//     where LSASS PPL or a firewall profile is off by default);
//   - the confirmed file indicator already drives the verdict on its own, so
//     the second rule could only restate it.
//
// A new rule must define its linking entity, input independence, time
// semantics, benign combinations and resulting class/risk/confidence, and ship
// with a positive test built from the producer's real output plus a
// benign/negative test (see TestCorrelationRulesMatchProducerSemantics).
var correlationRules = []correlationRule{}

func conditionMatches(c cond, byModule map[string][]Finding) []Finding {
	findings := byModule[c.Module]
	if len(findings) == 0 {
		return nil
	}
	var matched []Finding
	for _, f := range findings {
		if c.Kind != "" && f.Kind != c.Kind {
			continue
		}
		if c.EvidenceClass != "" && f.EvidenceClass != c.EvidenceClass {
			continue
		}
		if f.Confidence < c.ConfidenceMin {
			continue
		}
		matched = append(matched, f)
	}
	return matched
}

// Correlate runs every rule against the merged finding set and returns
// new factual correlation findings to append.
func Correlate(findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}
	byModule := map[string][]Finding{}
	for _, f := range findings {
		byModule[f.Module] = append(byModule[f.Module], f)
	}

	var out []Finding
	for _, rule := range correlationRules {
		allMatched := make([]Finding, 0, 4)
		fires := true
		for _, c := range rule.Conds {
			matched := conditionMatches(c, byModule)
			if len(matched) == 0 {
				fires = false
				break
			}
			allMatched = append(allMatched, matched...)
		}
		if !fires {
			continue
		}

		seenTitle := map[string]bool{}
		var titles []string
		modSeen := map[string]bool{}
		var modules []string
		confidence := 100
		for _, f := range allMatched {
			if !seenTitle[f.Title] {
				seenTitle[f.Title] = true
				titles = append(titles, f.Title)
				if len(titles) == 10 {
					break
				}
			}
		}
		for _, f := range allMatched {
			if f.Confidence < confidence {
				confidence = f.Confidence
			}
			if !modSeen[f.Module] {
				modSeen[f.Module] = true
				modules = append(modules, f.Module)
			}
		}

		f := NewFinding("correlation_engine", rule.Risk,
			fmt.Sprintf("Correlated observations: %s", rule.Name), rule.Description)
		f.Kind = rule.Kind
		f.EvidenceClass = rule.EvidenceClass
		f.Confidence = confidence
		f.Details = map[string]any{
			"correlation_name":    rule.Name,
			"correlated_modules":  modules,
			"correlated_findings": titles,
			"conditions_matched":  len(rule.Conds),
		}
		f.Remediation = "Review the source observations and establish whether a relationship exists."
		out = append(out, f)
	}
	return out
}
