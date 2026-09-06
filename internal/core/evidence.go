package core

import "strings"

// EvidenceClass describes what a finding means, independently from how severe
// the underlying condition would be if true. This separation is intentional:
// a security posture gap can be severe without being evidence of compromise.
type EvidenceClass string

const (
	EvidenceConfirmedIndicator EvidenceClass = "CONFIRMED_INDICATOR"
	EvidenceMaliciousBehavior  EvidenceClass = "MALICIOUS_BEHAVIOR"
	EvidenceForensicTrace      EvidenceClass = "FORENSIC_TRACE"
	EvidenceAnomaly            EvidenceClass = "ANOMALY"
	EvidenceExposure           EvidenceClass = "EXPOSURE"
	EvidencePosture            EvidenceClass = "POSTURE"
	EvidenceContext            EvidenceClass = "CONTEXT"
)

func (e EvidenceClass) String() string { return string(e) }

func (e EvidenceClass) Label() string {
	switch e {
	case EvidenceConfirmedIndicator:
		return "Confirmed indicator"
	case EvidenceMaliciousBehavior:
		return "Malicious behavior"
	case EvidenceForensicTrace:
		return "Forensic trace"
	case EvidenceAnomaly:
		return "Anomaly"
	case EvidenceExposure:
		return "Exposure"
	case EvidencePosture:
		return "Security posture"
	case EvidenceContext:
		return "Context"
	default:
		return "Unclassified"
	}
}

func (e EvidenceClass) Valid() bool {
	switch e {
	case EvidenceConfirmedIndicator, EvidenceMaliciousBehavior,
		EvidenceForensicTrace, EvidenceAnomaly, EvidenceExposure,
		EvidencePosture, EvidenceContext:
		return true
	default:
		return false
	}
}

// AffectsThreatAssessment reports whether the class is allowed to influence
// the endpoint compromise assessment on its own. Supporting observations such
// as posture, exposure, anomaly, and context remain visible in the report but
// do not make an otherwise clean endpoint "suspicious".
func (e EvidenceClass) AffectsThreatAssessment() bool {
	switch e {
	case EvidenceConfirmedIndicator, EvidenceMaliciousBehavior, EvidenceForensicTrace:
		return true
	default:
		return false
	}
}

func evidencePriority(e EvidenceClass) int {
	switch e {
	case EvidenceConfirmedIndicator:
		return 0
	case EvidenceMaliciousBehavior:
		return 1
	case EvidenceForensicTrace:
		return 2
	case EvidenceAnomaly:
		return 3
	case EvidenceExposure:
		return 4
	case EvidencePosture:
		return 5
	case EvidenceContext:
		return 6
	default:
		return 7
	}
}

// DefaultEvidenceClass provides a conservative migration default for existing
// collectors. New detections should set a more specific class when the module
// default is not semantically correct.
func DefaultEvidenceClass(module string) EvidenceClass {
	switch strings.TrimSpace(module) {
	case "file_scanner", "dns_scanner", "hosts_scanner", "network_scanner",
		"process_scanner", "persistence_scanner", "scheduled_task_scanner",
		"eventlog_scanner", "service_scanner", "memory_scanner", "correlation_engine":
		return EvidenceMaliciousBehavior
	case "prefetch_scanner", "amcache_scanner", "ps_history_scanner":
		return EvidenceForensicTrace
	case "attack_vector_scanner", "browser_scanner":
		return EvidenceAnomaly
	case "credential_scanner", "port_scanner":
		return EvidenceExposure
	case "security_config_scanner", "certificate_store_scanner", "vulnerability_scanner":
		return EvidencePosture
	case "usb_scanner":
		return EvidenceContext
	default:
		// Unknown/new modules fail safe: they stay visible but cannot
		// accidentally influence the endpoint compromise assessment until
		// their evidence semantics are explicitly designed.
		return EvidenceAnomaly
	}
}
