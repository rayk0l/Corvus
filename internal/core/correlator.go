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

// v3 module keys (snake_case) replace legacy display names.
var correlationRules = []correlationRule{
	{
		Name:          "System Log Clear + Disabled Security Control",
		Kind:          "correlation.log_clear_disabled_control",
		Description:   "A System log-clear event and disabled security control were observed on the same host.",
		Risk:          RiskHigh,
		EvidenceClass: EvidenceAnomaly,
		Conds: []cond{
			{Module: "eventlog_scanner", Kind: "eventlog.log_cleared", EvidenceClass: EvidenceMaliciousBehavior, ConfidenceMin: 75},
			{Module: "security_config_scanner", Kind: "security.control_disabled", EvidenceClass: EvidencePosture, ConfidenceMin: 75},
		},
	},
	{
		Name:          "System Log Clear + Confirmed File Indicator",
		Kind:          "correlation.log_clear_confirmed_file_indicator",
		Description:   "A System log-clear event and confirmed file indicator were observed on the same host.",
		Risk:          RiskCritical,
		EvidenceClass: EvidenceAnomaly,
		Conds: []cond{
			{Module: "eventlog_scanner", Kind: "eventlog.log_cleared", EvidenceClass: EvidenceMaliciousBehavior, ConfidenceMin: 75},
			{Module: "file_scanner", EvidenceClass: EvidenceConfirmedIndicator, ConfidenceMin: 80},
		},
	},
}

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

func correlationProcessLinkage(a, b Finding) ProcessLinkage {
	return ProcessLinkageBetween(a, b)
}

func correlationInputsMayBeDependent(findings []Finding) bool {
	for i := range findings {
		for j := i + 1; j < len(findings); j++ {
			if FindingsKnownDependent(findings[i], findings[j]) {
				return true
			}
		}
	}
	return false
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
