package core

import (
	"fmt"
	"strings"
)

// Cross-module correlation engine — port of legacy correlator.py.
// Rule-based attack-chain detection: each rule fires only when ALL its
// conditions match across DIFFERENT collectors, surfacing chains no
// single module could see alone.

type cond struct {
	Module        string
	TitleContains string
	HasRiskMin    bool
	RiskMin       RiskLevel
	Any           bool
}

type correlationRule struct {
	Name        string
	Description string
	MitreID     string
	Risk        RiskLevel
	Conds       []cond
}

// v3 module keys (snake_case) replace legacy display names.
var correlationRules = []correlationRule{
	{
		Name:        "Active C2 Implant",
		Description: "A process communicates with a known malicious C2 IP while persistence mechanisms are active — strong indicator of an active compromise.",
		MitreID:     "T1071",
		Risk:        RiskCritical,
		Conds: []cond{
			{Module: "network_scanner", TitleContains: "malicious ip"},
			{Module: "persistence_scanner", Any: true},
		},
	},
	{
		Name:        "Credential Theft + Suspicious Network",
		Description: "Exposed credentials detected alongside suspicious outbound activity — credentials may be exfiltrated.",
		MitreID:     "T1005",
		Risk:        RiskCritical,
		Conds: []cond{
			{Module: "credential_scanner", HasRiskMin: true, RiskMin: RiskMedium},
			{Module: "network_scanner", HasRiskMin: true, RiskMin: RiskHigh},
		},
	},
	{
		Name:        "Defense Evasion Chain",
		Description: "Security logging was cleared AND Windows Defender monitoring tampered with — attackers blind defenses before payloads.",
		MitreID:     "T1562.001",
		Risk:        RiskHigh,
		Conds: []cond{
			{Module: "eventlog_scanner", TitleContains: "clear"},
			{Module: "security_config_scanner", TitleContains: "disabled"},
		},
	},
	{
		Name:        "Packed Binary + Network Activity",
		Description: "A packed executable present alongside suspicious connections — strong malware indicator.",
		MitreID:     "T1027.002",
		Risk:        RiskHigh,
		Conds: []cond{
			{Module: "file_scanner", TitleContains: "packed"},
			{Module: "network_scanner", HasRiskMin: true, RiskMin: RiskMedium},
		},
	},
	{
		Name:        "LOLBin Abuse + Scheduled Task Persistence",
		Description: "LOLBin abuse combined with suspicious scheduled tasks — common fileless persistence pattern.",
		MitreID:     "T1218",
		Risk:        RiskHigh,
		Conds: []cond{
			{Module: "process_scanner", TitleContains: "cmdline"},
			{Module: "scheduled_task_scanner", HasRiskMin: true, RiskMin: RiskMedium},
		},
	},
	{
		Name:        "Suspicious Service + Network Activity",
		Description: "A new service installed alongside active connections — persistence plus C2/exfiltration.",
		MitreID:     "T1543.003",
		Risk:        RiskHigh,
		Conds: []cond{
			{Module: "eventlog_scanner", TitleContains: "service installed"},
			{Module: "network_scanner", HasRiskMin: true, RiskMin: RiskMedium},
		},
	},
	{
		Name:        "Log Tampering + Malicious Activity",
		Description: "Security logs cleared while other scanners report high-severity activity — strong compromise indicator.",
		MitreID:     "T1070.001",
		Risk:        RiskCritical,
		Conds: []cond{
			{Module: "eventlog_scanner", TitleContains: "log"},
			{Module: "file_scanner", HasRiskMin: true, RiskMin: RiskHigh},
		},
	},
}

func riskOrder(r RiskLevel) int { return int(r) }

func conditionMatches(c cond, byModule map[string][]Finding) []Finding {
	findings := byModule[c.Module]
	if len(findings) == 0 {
		return nil
	}
	var matched []Finding
	for _, f := range findings {
		if c.TitleContains != "" &&
			!strings.Contains(strings.ToLower(f.Title), strings.ToLower(c.TitleContains)) {
			continue
		}
		if c.HasRiskMin && riskOrder(f.Risk) > riskOrder(c.RiskMin) {
			continue
		}
		matched = append(matched, f)
	}
	if c.Any && c.TitleContains == "" && !c.HasRiskMin {
		return findings // whole module counts
	}
	return matched
}

// Correlate runs every rule against the merged finding set and returns
// new chain findings to APPEND.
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
			if !modSeen[f.Module] {
				modSeen[f.Module] = true
				modules = append(modules, f.Module)
			}
		}

		f := NewFinding("correlation_engine", rule.Risk,
			fmt.Sprintf("Attack Chain: %s", rule.Name), rule.Description)
		f.Confidence = 80
		f.Details = map[string]any{
			"chain_name":          rule.Name,
			"correlated_modules":  modules,
			"correlated_findings": titles,
			"conditions_matched":  len(rule.Conds),
		}
		f.MitreID = rule.MitreID
		f.Remediation = "Correlated alert — investigate each linked finding and assess the overall chain."
		out = append(out, f)
	}
	return out
}
