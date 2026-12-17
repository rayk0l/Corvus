package network

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
	gnet "github.com/shirou/gopsutil/v4/net"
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

type cancelAfterChecksContext struct {
	context.Context
	checks   int
	cancelAt int
}

func (c *cancelAfterChecksContext) Err() error {
	c.checks++
	if c.checks >= c.cancelAt {
		return context.Canceled
	}
	return nil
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
					"pid": int32(101), "indicator_list": "tp/bad_ips.txt",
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
					"pid": int32(202), "tor_exit_node": true, "indicator_list": "tp/tor_exits.txt",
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
			wantKinds: []string{"network.threat_intel_peer", "network.threat_intel_peer"},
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
			name: "same process name and peer IP remain distinct across owning PIDs",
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
			wantKinds: []string{"network.dual_use_process_peer", "network.dual_use_process_peer"},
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

func TestConnectionObservationPreservesSocketAndProcessIdentity(t *testing.T) {
	observed := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	start := observed.Add(-time.Hour)
	stat := gnet.ConnectionStat{
		Status: "ESTABLISHED", Pid: 4242,
		Laddr: gnet.Addr{IP: "10.0.0.4", Port: 50123},
		Raddr: gnet.Addr{IP: "203.0.113.10", Port: 443},
	}
	observation := connectionObservationFromStat(stat, collectorutil.ProcInfo{
		PID: 4242, Name: "agent.exe", Exe: `C:\Program Files\Agent\agent.exe`, StartTime: &start,
	}, observed, observed, "network:000001")
	findings := analyseConnections([]connectionObservation{observation}, map[string]bool{"203.0.113.10": true}, nil)
	if len(findings) != 1 {
		t.Fatalf("analyseConnections() emitted %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.ProcessID == nil || *f.ProcessID != 4242 || f.ProcessStartTime == nil || !f.ProcessStartTime.Equal(start) {
		t.Errorf("process instance identity was not preserved: %+v", f)
	}
	if f.ObservedAt == nil || !f.ObservedAt.Equal(observed) || f.RawObservationID != "network:000001" {
		t.Errorf("snapshot observation identity was not preserved: %+v", f)
	}
	if f.ProcessName != "agent.exe" || f.ExecutablePath != `C:\Program Files\Agent\agent.exe` {
		t.Errorf("process context = %q/%q", f.ProcessName, f.ExecutablePath)
	}
	for key, want := range map[string]any{
		"local_ip": "10.0.0.4", "local_port": 50123, "remote_ip": "203.0.113.10",
		"remote_port": 443, "protocol": "tcp", "socket_state": "ESTABLISHED", "pid": int32(4242),
	} {
		if fmt.Sprint(f.Details[key]) != fmt.Sprint(want) {
			t.Errorf("Details[%q] = %#v, want %#v", key, f.Details[key], want)
		}
	}
	for _, key := range []string{"socket_start_time", "network_start_time", "connection_created_at"} {
		if _, present := f.Details[key]; present {
			t.Errorf("fabricated network start field %q", key)
		}
	}
}

func TestConnectionObservationLookupFailurePreservesOnlyRawOwnerPID(t *testing.T) {
	observed := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	stat := gnet.ConnectionStat{
		Status: "ESTABLISHED", Pid: 5150,
		Laddr: gnet.Addr{IP: "10.0.0.4", Port: 50124},
		Raddr: gnet.Addr{IP: "203.0.113.11", Port: 443},
	}
	observation := connectionObservationFromStat(stat, collectorutil.ProcInfo{
		PID: 5150, ProcessMetadataUnavailable: []string{"executable_path", "process_name", "process_start_time"},
	}, observed, observed, "network:000002")
	findings := analyseConnections([]connectionObservation{observation}, map[string]bool{"203.0.113.11": true}, nil)
	if len(findings) != 1 {
		t.Fatalf("raw peer observation was lost after process lookup failure: %+v", findings)
	}
	f := findings[0]
	if f.ProcessID == nil || *f.ProcessID != 5150 || f.ProcessStartTime != nil || f.ProcessName != "" || f.ExecutablePath != "" {
		t.Fatalf("lookup failure fabricated process identity: %+v", f)
	}
	if strings.Join(f.ProcessMetadataUnavailable, ",") != "executable_path,process_name,process_start_time" {
		t.Errorf("metadata failure not preserved: %v", f.ProcessMetadataUnavailable)
	}
	if strings.Contains(strings.ToLower(f.Description), "process '") {
		t.Errorf("description attributed unresolved process metadata: %q", f.Description)
	}
}

func TestConnectionObservationRejectsProcessStartedAfterSocketSnapshot(t *testing.T) {
	observed := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	candidateStart := observed.Add(time.Second)
	stat := gnet.ConnectionStat{
		Status: "ESTABLISHED", Pid: 5151,
		Laddr: gnet.Addr{IP: "10.0.0.4", Port: 50124},
		Raddr: gnet.Addr{IP: "203.0.113.13", Port: 443},
	}
	observation := connectionObservationFromStat(stat, collectorutil.ProcInfo{
		PID: 5151, Name: "replacement.exe", Exe: `C:\Temp\replacement.exe`, StartTime: &candidateStart,
	}, observed, observed, "network:000003")
	findings := analyseConnections([]connectionObservation{observation}, map[string]bool{"203.0.113.13": true}, nil)
	if len(findings) != 1 {
		t.Fatalf("raw peer observation was lost after incompatible process lookup: %+v", findings)
	}
	f := findings[0]
	if f.ProcessStartTime != nil || f.ProcessName != "" || f.ExecutablePath != "" {
		t.Fatalf("post-snapshot process was attributed to socket: %+v", f)
	}
	if strings.Join(f.ProcessMetadataUnavailable, ",") != "process_identity" {
		t.Errorf("incompatible owner identity was not made visible: %v", f.ProcessMetadataUnavailable)
	}
}

func TestScanDoesNotUseUnverifiedProcessLookupForBehavioralFinding(t *testing.T) {
	observed := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	s := &Scanner{
		connections: func(context.Context, string) ([]gnet.ConnectionStat, error) {
			return []gnet.ConnectionStat{{
				Status: "ESTABLISHED", Pid: 6160,
				Laddr: gnet.Addr{IP: "10.0.0.4", Port: 50125},
				Raddr: gnet.Addr{IP: "203.0.113.12", Port: 9443},
			}}, nil
		},
		resolve: func(context.Context, int32) collectorutil.ProcInfo {
			return collectorutil.ProcInfo{
				PID: 6160, Name: "helper.exe", Exe: `C:\Users\alice\AppData\Local\Temp\helper.exe`,
				ProcessMetadataUnavailable: []string{"process_start_time"},
			}
		},
		now: func() time.Time { return observed },
	}
	findings, err := s.Scan(context.Background(), &core.Config{})
	if !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatal("unavailable process metadata did not mark Network coverage incomplete")
	}
	if len(findings) != 0 {
		t.Fatalf("unverified process lookup created behavioral Network finding: %+v", findings)
	}
}

func TestMultipleFindingsFromSocketShareRawObservationIdentity(t *testing.T) {
	findings := analyseConnections([]connectionObservation{{
		rawObservationID: "network:000001", status: "ESTABLISHED",
		remoteIP: "192.0.2.80", remotePort: 80, processName: "certutil.exe", pid: 800,
	}}, nil, map[string]bool{"192.0.2.80": true})
	if len(findings) != 2 {
		t.Fatalf("expected Tor context plus dual-use observation, got %+v", findings)
	}
	if findings[0].RawObservationID != "network:000001" || findings[1].RawObservationID != "network:000001" {
		t.Fatalf("socket-derived findings lost shared raw identity: %+v", findings)
	}
	if !core.FindingsKnownDependent(findings[0], findings[1]) {
		t.Fatal("findings from one socket observation were treated as independent")
	}
}

func TestScanUsesEnumerationLowerBoundForOwnerIdentity(t *testing.T) {
	before := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	after := before.Add(2 * time.Second)
	replacementStart := before.Add(time.Second)
	clockCalls := 0
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tp", "bad_ips.txt"), []byte("203.0.113.14\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Scanner{
		connections: func(context.Context, string) ([]gnet.ConnectionStat, error) {
			return []gnet.ConnectionStat{{Status: "ESTABLISHED", Pid: 7000, Raddr: gnet.Addr{IP: "203.0.113.14", Port: 443}}}, nil
		},
		resolve: func(context.Context, int32) collectorutil.ProcInfo {
			return collectorutil.ProcInfo{PID: 7000, Name: "replacement.exe", Exe: `C:\Temp\replacement.exe`, StartTime: &replacementStart}
		},
		now: func() time.Time {
			clockCalls++
			if clockCalls == 1 {
				return before
			}
			return after
		},
	}
	findings, err := s.Scan(context.Background(), &core.Config{SigpackDir: dir})
	if !errors.Is(err, core.ErrPartialCoverage) || len(findings) != 1 {
		t.Fatalf("Scan() findings=%+v err=%v", findings, err)
	}
	f := findings[0]
	if f.ProcessID == nil || *f.ProcessID != 7000 || f.ProcessStartTime != nil || f.ProcessName != "" {
		t.Fatalf("replacement process was attributed to socket snapshot: %+v", f)
	}
	if f.ObservedAt == nil || !f.ObservedAt.Equal(after) {
		t.Errorf("reported snapshot time = %v, want %s", f.ObservedAt, after)
	}
}

func TestScanCachesVerifiedProcessLookupAndReturnsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	lookups := 0
	start := time.Now().UTC().Add(-time.Hour)
	s := &Scanner{
		connections: func(context.Context, string) ([]gnet.ConnectionStat, error) {
			return []gnet.ConnectionStat{
				{Status: "ESTABLISHED", Pid: 7100, Raddr: gnet.Addr{IP: "192.0.2.90", Port: 80}},
				{Status: "ESTABLISHED", Pid: 7100, Raddr: gnet.Addr{IP: "192.0.2.91", Port: 80}},
			}, nil
		},
		resolve: func(context.Context, int32) collectorutil.ProcInfo {
			lookups++
			if lookups == 1 {
				cancel()
			}
			return collectorutil.ProcInfo{PID: 7100, Name: "certutil.exe", StartTime: &start}
		},
		now: func() time.Time { return time.Now().UTC() },
	}
	findings, err := s.Scan(ctx, &core.Config{})
	if !errors.Is(err, context.Canceled) || len(findings) != 0 {
		t.Fatalf("mid-enrichment cancellation findings=%+v err=%v", findings, err)
	}
	if lookups != 1 {
		t.Errorf("process resolver calls = %d, want one cached lookup", lookups)
	}
}

func TestScanCachesVerifiedProcessLookupPerPID(t *testing.T) {
	lookups := 0
	start := time.Now().UTC().Add(-time.Hour)
	s := &Scanner{
		connections: func(context.Context, string) ([]gnet.ConnectionStat, error) {
			return []gnet.ConnectionStat{
				{Status: "ESTABLISHED", Pid: 7150, Raddr: gnet.Addr{IP: "192.0.2.93", Port: 80}},
				{Status: "ESTABLISHED", Pid: 7150, Raddr: gnet.Addr{IP: "192.0.2.94", Port: 80}},
			}, nil
		},
		resolve: func(context.Context, int32) collectorutil.ProcInfo {
			lookups++
			return collectorutil.ProcInfo{PID: 7150, Name: "browser.exe", StartTime: &start}
		},
		now: func() time.Time { return time.Now().UTC() },
	}
	if findings, err := s.Scan(context.Background(), &core.Config{}); err != nil || len(findings) != 0 {
		t.Fatalf("Scan() findings=%+v err=%v", findings, err)
	}
	if lookups != 1 {
		t.Errorf("process resolver calls = %d, want one per PID", lookups)
	}
}

func TestUnresolvedTorPeerUsesOwnerNeutralRemediation(t *testing.T) {
	findings := analyseConnections([]connectionObservation{{
		status: "ESTABLISHED", remoteIP: "192.0.2.92", remotePort: 9001, pid: 7200,
		processMetadataUnavailable: []string{"process_start_time"},
	}}, nil, map[string]bool{"192.0.2.92": true})
	if len(findings) != 1 {
		t.Fatalf("Tor observation missing: %+v", findings)
	}
	if strings.Contains(strings.ToLower(findings[0].Remediation), "process") {
		t.Errorf("unresolved owner remediation implies process attribution: %q", findings[0].Remediation)
	}
}

func TestAnalyseConnectionsReturnsPartialFindingsOnCancellation(t *testing.T) {
	ctx := &cancelAfterChecksContext{Context: context.Background(), cancelAt: 2}
	observations := []connectionObservation{
		{status: "ESTABLISHED", remoteIP: "192.0.2.95", remotePort: 443, rawObservationID: "network:000001"},
		{status: "ESTABLISHED", remoteIP: "192.0.2.96", remotePort: 443, rawObservationID: "network:000002"},
	}
	findings, err := analyseConnectionsContext(ctx, observations, map[string]bool{"192.0.2.95": true, "192.0.2.96": true}, nil)
	if !errors.Is(err, context.Canceled) || len(findings) != 1 {
		t.Fatalf("analysis cancellation findings=%+v err=%v", findings, err)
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
			name:        "network path is not opened for verification",
			result:      wintrust.Result{NotAccessed: "network path, not accessed"},
			wantStatus:  "not verified: network path, not accessed",
			wantFinding: true,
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
