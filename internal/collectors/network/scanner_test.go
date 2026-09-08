package network

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

type findingExpectation struct {
	kind                      string
	evidenceClass             core.EvidenceClass
	risk                      core.RiskLevel
	confidence                int
	mitreID                   string
	titleContains             []string
	descriptionContains       []string
	userTextMustNotContain    []string
	remediationMustNotContain []string
	details                   map[string]any
	detailKeysAbsent          []string
}

// Mutation caught: any Network finding branch emits the wrong stable identity,
// classification, confidence, factual narrative, details, or assessment effect.
func TestAnalyseConnectionsFindingSemantics(t *testing.T) {
	tests := []struct {
		name         string
		observations []connectionObservation
		badIPs       map[string]bool
		torExits     map[string]bool
		want         findingExpectation
	}{
		{
			name: "threat-intelligence peer membership is a non-assessment-bearing anomaly",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "203.0.113.10", remotePort: 8443,
				processName: "agent.exe", processPath: `C:\Program Files\Agent\agent.exe`, pid: 101,
			}},
			badIPs: map[string]bool{"203.0.113.10": true},
			want: findingExpectation{
				kind:          "network.threat_intel_peer",
				evidenceClass: core.EvidenceClass("ANOMALY"),
				risk:          core.RiskCritical,
				confidence:    95,
				mitreID:       "",
				titleContains: []string{
					"established tcp peer ip",
					"matched local threat-intelligence set",
				},
				descriptionContains: []string{
					"established tcp peer ip 203.0.113.10",
					"matched the local threat-intelligence set",
				},
				userTextMustNotContain: []string{
					"c2", "outbound", "malware", "malicious", "attacker",
					"compromise", "downloaded", "fetched", "payload", "executed",
					"execution", "exfiltration", "inbound",
				},
				remediationMustNotContain: []string{
					"kill", "terminate", "block", "quarantine", "delete",
				},
				details: map[string]any{
					"remote_ip": "203.0.113.10", "remote_port": 8443,
					"process": "agent.exe", "process_path": `C:\Program Files\Agent\agent.exe`,
					"pid": int32(101),
				},
			},
		},
		{
			name: "Tor exit-list membership is neutral investigative context",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "198.51.100.20", remotePort: 9001,
				processName: "browser.exe", processPath: `C:\Program Files\Browser\browser.exe`, pid: 202,
			}},
			torExits: map[string]bool{"198.51.100.20": true},
			want: findingExpectation{
				kind:          "network.tor_exit_peer",
				evidenceClass: core.EvidenceClass("CONTEXT"),
				risk:          core.RiskInfo,
				confidence:    55,
				mitreID:       "",
				titleContains: []string{
					"established tcp peer ip",
					"tor exit list",
				},
				descriptionContains: []string{
					"peer ip 198.51.100.20",
					"local tor exit list",
				},
				userTextMustNotContain: []string{
					"c2", "exfiltration", "outbound", "inbound", "malware",
					"malicious", "payload", "downloaded", "fetched", "executed", "execution",
				},
				details: map[string]any{
					"remote_ip": "198.51.100.20", "remote_port": 9001,
					"process": "browser.exe", "process_path": `C:\Program Files\Browser\browser.exe`,
					"pid": int32(202), "tor_exit_node": true,
				},
			},
		},
		{
			name: "named dual-use process peer is an anomaly",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.30", remotePort: 80,
				processName: "CERTUTIL.EXE", processPath: `C:\Windows\System32\certutil.exe`, pid: 303,
			}},
			want: findingExpectation{
				kind:          "network.dual_use_process_peer",
				evidenceClass: core.EvidenceClass("ANOMALY"),
				risk:          core.RiskHigh,
				confidence:    85,
				mitreID:       "",
				titleContains: []string{
					"established tcp peer",
					"dual-use process",
				},
				descriptionContains: []string{
					"established tcp peer 192.0.2.30",
					"process basename certutil.exe",
				},
				userTextMustNotContain: []string{
					"->", "outbound", "inbound", "should never", "kill", "malware",
					"malicious", "payload", "downloaded", "fetched", "executed", "execution",
					"http", "https",
				},
				remediationMustNotContain: []string{"kill", "terminate", "block", "quarantine", "delete"},
				details: map[string]any{
					"remote_ip": "192.0.2.30", "remote_port": 80,
					"process": "CERTUTIL.EXE", "process_path": `C:\Windows\System32\certutil.exe`,
					"pid": int32(303),
				},
			},
		},
		{
			name: "script engine peer on a port other than 443 is an anomaly",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.40", remotePort: 8080,
				processName: "wscript.exe", processPath: `C:\Windows\System32\wscript.exe`, pid: 404,
			}},
			want: findingExpectation{
				kind:          "network.script_engine_peer",
				evidenceClass: core.EvidenceClass("ANOMALY"),
				risk:          core.RiskMedium,
				confidence:    70,
				mitreID:       "",
				titleContains: []string{
					"script engine",
					"established tcp peer",
				},
				descriptionContains: []string{"remote peer port 8080 is not 443"},
				userTextMustNotContain: []string{
					"->", "outbound", "inbound", "non-https", "http", "https", "malware",
					"malicious", "payload", "downloaded", "fetched", "executed", "execution",
				},
				remediationMustNotContain: []string{"kill", "terminate", "block", "quarantine", "delete"},
				details: map[string]any{
					"remote_ip": "192.0.2.40", "remote_port": 8080,
					"process": "wscript.exe", "process_path": `C:\Windows\System32\wscript.exe`,
					"pid": int32(404),
				},
			},
		},
		{
			name: "user-location marker with unestablished signature trust is an anomaly",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.50", remotePort: 9443,
				processName: "helper.exe", processPath: `C:\Users\alice\AppData\Local\Temp\helper.exe`, pid: 505,
				userPathMatched: true,
				signature: signatureObservation{
					signed: false, trusted: false, revoked: false, status: "verification unavailable",
				},
			}},
			want: findingExpectation{
				kind:          "network.user_path_connection",
				evidenceClass: core.EvidenceClass("ANOMALY"),
				risk:          core.RiskMedium,
				confidence:    55,
				mitreID:       "",
				titleContains: []string{
					"user-location",
					"established tcp peer",
				},
				descriptionContains: []string{
					"path matched the configured user-location marker",
					"signature trust was not established",
				},
				userTextMustNotContain: []string{
					"->", "outbound", "inbound", "unsigned", "malware", "malicious",
					"payload", "downloaded", "fetched", "executed", "execution",
				},
				remediationMustNotContain: []string{"kill", "terminate", "block", "quarantine", "delete"},
				details: map[string]any{
					"remote_ip": "192.0.2.50", "remote_port": 9443,
					"process": "helper.exe", "process_path": `C:\Users\alice\AppData\Local\Temp\helper.exe`,
					"pid": int32(505), "signature_status": "verification unavailable",
				},
				detailKeysAbsent: []string{"signature_signed", "signature_trusted", "signature_revoked"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyseConnections(tt.observations, tt.badIPs, tt.torExits)
			if len(got) != 1 {
				t.Fatalf("analyseConnections() emitted %d findings, want 1: %+v", len(got), got)
			}
			assertFinding(t, got[0], tt.want)

			assessment := core.Assess([]core.Result{{
				Scanner: moduleName, Required: true, Status: core.StatusSuccess, Findings: got,
			}}, true, false)
			if assessment.Verdict != core.Verdict("NO_INDICATORS_DETECTED") {
				t.Fatalf("finding changed assessment to %s, want NO_INDICATORS_DETECTED", assessment.Verdict)
			}
		})
	}
}

// Mutation caught: filtering or branch ordering admits private/non-established
// traffic, trusted software, a script-engine port 443 peer, or duplicate lower-priority interpretations.
func TestAnalyseConnectionsSuppressionsAndPrecedence(t *testing.T) {
	tests := []struct {
		name         string
		observations []connectionObservation
		badIPs       map[string]bool
		torExits     map[string]bool
		wantKinds    []string
	}{
		{
			name: "private peer ignored",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "10.0.0.8", remotePort: 80,
				processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 601,
			}},
			badIPs: map[string]bool{"10.0.0.8": true},
		},
		{
			name: "loopback peer ignored",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "127.0.0.1", remotePort: 8080,
				processName: "wscript.exe", processPath: `C:\Windows\System32\wscript.exe`, pid: 602,
			}},
		},
		{
			name: "non-established peer ignored",
			observations: []connectionObservation{{
				status: "LISTEN", remoteIP: "192.0.2.60", remotePort: 80,
				processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 603,
			}},
			badIPs: map[string]bool{"192.0.2.60": true},
		},
		{
			name: "trusted non-revoked user-location process suppressed",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.61", remotePort: 443,
				processName: "updater.exe", processPath: `C:\Users\alice\AppData\Local\Vendor\updater.exe`, pid: 604,
				userPathMatched: true,
				signature: signatureObservation{
					signed: true, trusted: true, revoked: false, status: "trusted",
				},
			}},
		},
		{
			name: "bad-IP membership suppresses Tor and behavioral interpretations across duplicate sockets",
			observations: []connectionObservation{
				{
					status: "ESTABLISHED", remoteIP: "192.0.2.62", remotePort: 80,
					processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 605,
				},
				{
					status: "ESTABLISHED", remoteIP: "192.0.2.62", remotePort: 8443,
					processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 605,
				},
			},
			badIPs:    map[string]bool{"192.0.2.62": true},
			torExits:  map[string]bool{"192.0.2.62": true},
			wantKinds: []string{"network.threat_intel_peer"},
		},
		{
			name: "port 443 suppresses script-engine interpretation",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.63", remotePort: 443,
				processName: "cscript.exe", processPath: `C:\Windows\System32\cscript.exe`, pid: 606,
			}},
		},
		{
			name: "ordinary process with external peer emits none",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.64", remotePort: 443,
				processName: "browser.exe", processPath: `C:\Program Files\Browser\browser.exe`, pid: 607,
			}},
		},
		{
			name: "same process name and peer IP are emitted once",
			observations: []connectionObservation{
				{
					status: "ESTABLISHED", remoteIP: "192.0.2.66", remotePort: 80,
					processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 609,
				},
				{
					status: "ESTABLISHED", remoteIP: "192.0.2.66", remotePort: 8443,
					processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 610,
				},
			},
			wantKinds: []string{"network.dual_use_process_peer"},
		},
		{
			name: "Tor context can coexist with one behavioral view without assessment escalation",
			observations: []connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.65", remotePort: 80,
				processName: "certutil.exe", processPath: `C:\Windows\System32\certutil.exe`, pid: 608,
			}},
			torExits:  map[string]bool{"192.0.2.65": true},
			wantKinds: []string{"network.tor_exit_peer", "network.dual_use_process_peer"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := analyseConnections(tt.observations, tt.badIPs, tt.torExits)
			if len(got) != len(tt.wantKinds) {
				t.Fatalf("analyseConnections() emitted %d findings, want %d: %+v", len(got), len(tt.wantKinds), got)
			}
			for i, wantKind := range tt.wantKinds {
				if got[i].Kind != wantKind {
					t.Errorf("finding[%d].Kind = %q, want %q", i, got[i].Kind, wantKind)
				}
			}

			assessment := core.Assess([]core.Result{{
				Scanner: moduleName, Required: true, Status: core.StatusSuccess, Findings: got,
			}}, true, false)
			if assessment.Verdict != core.Verdict("NO_INDICATORS_DETECTED") {
				t.Fatalf("findings changed assessment to %s, want NO_INDICATORS_DETECTED", assessment.Verdict)
			}
		})
	}
}

// Mutation caught: Authenticode adapter states are overstated or ambiguous
// zero results serialize false signed/trusted/revoked values as observed facts.
func TestObserveSignatureFacts(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Authenticode adapter distinctions")
	}

	tests := []struct {
		name            string
		result          wintrust.Result
		wantStatus      string
		wantSigned      bool
		wantTrusted     bool
		wantRevoked     bool
		wantFinding     bool
		wantDetailFacts map[string]any
	}{
		{
			name: "trusted",
			result: wintrust.Result{
				Signed: true, Trusted: true, Revoked: false,
			},
			wantStatus: "trusted", wantSigned: true, wantTrusted: true,
		},
		{
			name: "locally revoked",
			result: wintrust.Result{
				Signed: true, Trusted: true, Revoked: true,
			},
			wantStatus: "revoked by local revocation list", wantSigned: true, wantTrusted: true, wantRevoked: true,
			wantFinding: true,
			wantDetailFacts: map[string]any{
				"signature_signed": true, "signature_trusted": true, "signature_revoked": true,
			},
		},
		{
			name: "signed but untrusted",
			result: wintrust.Result{
				Signed: true, Trusted: false, Revoked: false,
			},
			wantStatus: "signed but trust not established", wantSigned: true,
			wantFinding: true,
			wantDetailFacts: map[string]any{
				"signature_signed": true, "signature_trusted": false, "signature_revoked": false,
			},
		},
		{
			name:        "zero result remains ambiguous",
			result:      wintrust.Result{},
			wantStatus:  "unsigned or verification unavailable",
			wantFinding: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observeSignature(tt.result)
			if got.status != tt.wantStatus || got.signed != tt.wantSigned ||
				got.trusted != tt.wantTrusted || got.revoked != tt.wantRevoked {
				t.Fatalf("observeSignature() = %+v, want status=%q signed=%t trusted=%t revoked=%t",
					got, tt.wantStatus, tt.wantSigned, tt.wantTrusted, tt.wantRevoked)
			}

			findings := analyseConnections([]connectionObservation{{
				status: "ESTABLISHED", remoteIP: "192.0.2.70", remotePort: 9443,
				processName: "helper.exe", processPath: `C:\Users\alice\AppData\Local\Temp\helper.exe`, pid: 700,
				userPathMatched: true, signature: got,
			}}, nil, nil)
			if !tt.wantFinding {
				if len(findings) != 0 {
					t.Fatalf("trusted non-revoked signature emitted finding: %+v", findings)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("analyseConnections() emitted %d findings, want 1", len(findings))
			}
			details := findings[0].Details
			if details["signature_status"] != tt.wantStatus {
				t.Errorf("signature_status = %#v, want %q", details["signature_status"], tt.wantStatus)
			}
			for _, key := range []string{"signature_signed", "signature_trusted", "signature_revoked"} {
				want, known := tt.wantDetailFacts[key]
				got, present := details[key]
				if !known && present {
					t.Errorf("ambiguous signature detail %q unexpectedly emitted as %#v", key, got)
				}
				if known && (!present || got != want) {
					t.Errorf("signature detail %q = %#v (present=%t), want %#v", key, got, present, want)
				}
			}
		})
	}
}

func assertFinding(t *testing.T, got core.Finding, want findingExpectation) {
	t.Helper()
	if got.Kind != want.kind {
		t.Errorf("Kind = %q, want %q", got.Kind, want.kind)
	}
	if got.EvidenceClass != want.evidenceClass {
		t.Errorf("EvidenceClass = %q, want %q", got.EvidenceClass, want.evidenceClass)
	}
	if got.Risk != want.risk {
		t.Errorf("Risk = %s, want %s", got.Risk, want.risk)
	}
	if got.Confidence != want.confidence {
		t.Errorf("Confidence = %d, want %d", got.Confidence, want.confidence)
	}
	if got.MitreID != want.mitreID {
		t.Errorf("MitreID = %q, want %q", got.MitreID, want.mitreID)
	}
	assertContains(t, "Title", got.Title, want.titleContains)
	assertContains(t, "Description", got.Description, want.descriptionContains)
	assertNotContains(t, "Title/Description", got.Title+"\n"+got.Description, want.userTextMustNotContain)
	assertNotContains(t, "Remediation", got.Remediation, want.remediationMustNotContain)
	for key, wantValue := range want.details {
		gotValue, ok := got.Details[key]
		if !ok {
			t.Errorf("Details missing %q; got %+v", key, got.Details)
			continue
		}
		if fmt.Sprint(gotValue) != fmt.Sprint(wantValue) {
			t.Errorf("Details[%q] = %#v, want %#v", key, gotValue, wantValue)
		}
	}
	for _, key := range want.detailKeysAbsent {
		if gotValue, ok := got.Details[key]; ok {
			t.Errorf("Details[%q] = %#v, want key absent", key, gotValue)
		}
	}
}

func assertContains(t *testing.T, field, got string, wants []string) {
	t.Helper()
	lower := strings.ToLower(got)
	for _, want := range wants {
		if !strings.Contains(lower, strings.ToLower(want)) {
			t.Errorf("%s %q does not contain %q", field, got, want)
		}
	}
}

func assertNotContains(t *testing.T, field, got string, forbidden []string) {
	t.Helper()
	lower := strings.ToLower(got)
	for _, term := range forbidden {
		if strings.Contains(lower, strings.ToLower(term)) {
			t.Errorf("%s %q contains forbidden term %q", field, got, term)
		}
	}
}
