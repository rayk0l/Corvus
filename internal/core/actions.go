package core

import "strings"

// ActionsForFinding keeps the producer's observation-specific guidance as the
// first step and adds a class-proportionate verification step. The legacy
// remediation field remains available to older report consumers.
func ActionsForFinding(f Finding) []string {
	if len(f.RecommendedActions) > 0 {
		return append([]string(nil), f.RecommendedActions...)
	}
	var actions []string
	if first := strings.TrimSpace(f.Remediation); first != "" {
		actions = append(actions, first)
	}
	switch f.EvidenceClass {
	case EvidenceConfirmedIndicator:
		actions = append(actions, "Preserve the matched artifact and verify the indicator source, hash, and related execution evidence before response action.")
	case EvidenceMaliciousBehavior:
		actions = append(actions, "Preserve the source record and corroborate the observed behavior with an independent timestamped source.")
	case EvidenceForensicTrace:
		actions = append(actions, "Correlate the trace's source and event time with process, user, and file evidence.")
	case EvidenceAnomaly:
		switch f.Module {
		case "browser_scanner":
			actions = append(actions, "Compare the extension ID and permissions with the browser policy and approved inventory.")
		case "process_scanner":
			actions = append(actions, "Correlate the command syntax with process parent, signer, user and observed time.")
		case "file_scanner":
			actions = append(actions, "Compare the file hash, signer and path with a trusted deployment source.")
		case "network_scanner", "port_scanner":
			actions = append(actions, "Identify the owning process and compare the peer or listener with expected application activity.")
		case "service_scanner", "scheduled_task_scanner", "persistence_scanner":
			actions = append(actions, "Identify who created the entry and whether its command target matches approved software.")
		default:
			actions = append(actions, "Check whether the observed artifact or syntax is expected for this endpoint and owner.")
		}
	case EvidenceExposure, EvidencePosture:
		switch f.Module {
		case "credential_scanner":
			actions = append(actions, "Confirm the artifact's owner and access controls without copying secret values into the report.")
		case "security_config_scanner", "port_scanner":
			actions = append(actions, "Compare the observed state with the approved endpoint baseline and record the exception owner.")
		default:
			actions = append(actions, "Compare the observed state with the approved configuration and record the owner or exception.")
		}
	default:
		if len(actions) == 0 {
			actions = append(actions, "Record the observation as context and check its relevance to the incident timeline.")
		}
	}
	if len(actions) > 3 {
		actions = actions[:3]
	}
	return actions
}
