// Package network implements the established-connection collector.
//
// Port of legacy-python/src/scanners/network_scanner.py. IOC sets load
// from sigpack/tp/ when present (Phase 5 feed lands here); without a
// sigpack the collector still performs behaviour-based checks.
package network

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
	gnet "github.com/shirou/gopsutil/v4/net"
)

const moduleName = "network_scanner"

// dualUseProcesses are system utilities whose established peers merit review.
var dualUseProcesses = map[string]bool{
	"mshta.exe": true, "regsvr32.exe": true, "certutil.exe": true,
	"bitsadmin.exe": true, "msiexec.exe": true, "rundll32.exe": true,
}

// scriptEngines are reported when the observed remote peer port is not 443.
var scriptEngines = map[string]bool{
	"wscript.exe": true, "cscript.exe": true,
}

type connectionLister func(context.Context, string) ([]gnet.ConnectionStat, error)
type processResolver func(context.Context, int32) collectorutil.ProcInfo

type Scanner struct {
	connections connectionLister
	resolve     processResolver
	now         func() time.Time
}

type signatureObservation struct {
	signed  bool
	trusted bool
	revoked bool
	status  string
}

type connectionObservation struct {
	rawObservationID           string
	observedAt                 time.Time
	status                     string
	protocol                   string
	localIP                    string
	localPort                  int
	remoteIP                   string
	remotePort                 int
	processName                string
	processPath                string
	pid                        int32
	processStartTime           *time.Time
	processMetadataUnavailable []string
	userPathMatched            bool
	signature                  signatureObservation
}

func New() *Scanner {
	return &Scanner{
		connections: gnet.ConnectionsWithContext,
		resolve:     collectorutil.LookupProcessInfo,
		now:         func() time.Time { return time.Now().UTC() },
	}
}

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	badIPs := collectorutil.LoadIOCFile(cfg.SigpackDir, "tp/bad_ips.txt")
	torExits := collectorutil.LoadIOCFile(cfg.SigpackDir, "tp/tor_exits.txt")

	connections := s.connections
	if connections == nil {
		connections = gnet.ConnectionsWithContext
	}
	resolve := s.resolve
	if resolve == nil {
		resolve = collectorutil.LookupProcessInfo
	}
	now := s.now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	snapshotStartedAt := now().UTC()
	conns, err := connections(ctx, "tcp")
	if err != nil {
		return nil, fmt.Errorf("enumerate TCP connections: %w", err)
	}
	observedAt := now().UTC()

	observations := make([]connectionObservation, 0, len(conns))
	processes := make(map[int32]collectorutil.ProcInfo)
	incompletePIDs := make(map[int32]struct{})
	for _, c := range conns {
		select {
		case <-ctx.Done():
			return analyseConnections(observations, badIPs, torExits), ctx.Err()
		default:
		}
		if c.Status != "ESTABLISHED" || c.Raddr.Port == 0 {
			continue
		}
		remoteIP := fmt.Sprintf("%v", c.Raddr.IP)
		if remoteIP == "" || remoteIP == "<nil>" {
			continue
		}
		if collectorutil.IsPrivateIP(remoteIP) {
			continue
		}

		proc, present := processes[c.Pid]
		if !present {
			proc = resolve(ctx, c.Pid)
			processes[c.Pid] = proc
		}
		if err := ctx.Err(); err != nil {
			return analyseConnections(observations, badIPs, torExits), err
		}
		observation := connectionObservationFromStat(c, proc, snapshotStartedAt, observedAt, fmt.Sprintf("network:%06d", len(observations)+1))
		if len(observation.processMetadataUnavailable) > 0 {
			incompletePIDs[c.Pid] = struct{}{}
		}
		observation.userPathMatched = collectorutil.IsSuspiciousUserlandPath(observation.processPath)
		if observation.userPathMatched {
			observation.signature = observeSignature(wintrust.CheckFileSignature(observation.processPath))
		}
		if err := ctx.Err(); err != nil {
			return analyseConnections(observations, badIPs, torExits), err
		}
		observations = append(observations, observation)
	}
	if err := ctx.Err(); err != nil {
		return analyseConnections(observations, badIPs, torExits), err
	}
	findings, err := analyseConnectionsContext(ctx, observations, badIPs, torExits)
	if err != nil {
		return findings, err
	}
	if len(incompletePIDs) > 0 {
		return findings, fmt.Errorf("%w: process metadata unavailable for %d TCP owner(s)", core.ErrPartialCoverage, len(incompletePIDs))
	}
	return findings, nil
}

func connectionObservationFromStat(stat gnet.ConnectionStat, proc collectorutil.ProcInfo, identityNotAfter, observedAt time.Time, rawID string) connectionObservation {
	observation := connectionObservation{
		rawObservationID:           rawID,
		observedAt:                 observedAt.UTC(),
		status:                     stat.Status,
		protocol:                   "tcp",
		localIP:                    stat.Laddr.IP,
		localPort:                  int(stat.Laddr.Port),
		remoteIP:                   stat.Raddr.IP,
		remotePort:                 int(stat.Raddr.Port),
		pid:                        stat.Pid,
		processMetadataUnavailable: append([]string(nil), proc.ProcessMetadataUnavailable...),
	}
	if proc.PID == stat.Pid && proc.StartTime != nil && !proc.StartTime.After(identityNotAfter) {
		start := proc.StartTime.UTC()
		observation.processStartTime = &start
		observation.processName = proc.Name
		observation.processPath = proc.Exe
	} else if proc.PID != stat.Pid || proc.StartTime != nil {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "process_identity")
	} else if !containsString(observation.processMetadataUnavailable, "process_start_time") {
		observation.processMetadataUnavailable = append(observation.processMetadataUnavailable, "process_start_time")
	}
	sort.Strings(observation.processMetadataUnavailable)
	return observation
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func observeSignature(result wintrust.Result) signatureObservation {
	status := "unsigned or verification unavailable"
	if runtime.GOOS != "windows" {
		status = "unsupported"
	} else if result.NotAccessed != "" {
		status = "not verified: " + result.NotAccessed
	} else if result.Revoked {
		status = "revoked by local revocation list"
	} else if result.Trusted {
		status = "trusted"
	} else if result.Signed {
		status = "signed but trust not established"
	}
	return signatureObservation{
		signed:  result.Signed,
		trusted: result.Trusted,
		revoked: result.Revoked,
		status:  status,
	}
}

func analyseConnections(observations []connectionObservation, badIPs, torExits map[string]bool) []core.Finding {
	findings, _ := analyseConnectionsContext(context.Background(), observations, badIPs, torExits)
	return findings
}

func analyseConnectionsContext(ctx context.Context, observations []connectionObservation, badIPs, torExits map[string]bool) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	reported := make(map[string]bool)

	for index, observation := range observations {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		if observation.status != "ESTABLISHED" || observation.remotePort == 0 {
			continue
		}
		remoteIP := observation.remoteIP
		if remoteIP == "" || remoteIP == "<nil>" || collectorutil.IsPrivateIP(remoteIP) {
			continue
		}

		nameLower := strings.ToLower(observation.processName)
		reportKey := observation.rawObservationID
		if reportKey == "" {
			reportKey = fmt.Sprintf("network:%06d", index+1)
		}
		mkDetails := func(extra map[string]any) map[string]any {
			details := map[string]any{
				"local_ip":     observation.localIP,
				"local_port":   observation.localPort,
				"remote_ip":    remoteIP,
				"remote_port":  observation.remotePort,
				"protocol":     map[bool]string{true: observation.protocol, false: "tcp"}[observation.protocol != ""],
				"socket_state": observation.status,
			}
			if observation.processName != "" {
				details["process"] = observation.processName
			}
			if observation.processPath != "" {
				details["process_path"] = observation.processPath
			}
			if observation.pid > 0 {
				details["pid"] = observation.pid
			}
			for key, value := range extra {
				details[key] = value
			}
			return details
		}
		attachIdentity := func(f *core.Finding) {
			if observation.pid > 0 {
				pid := observation.pid
				f.ProcessID = &pid
			}
			if observation.processStartTime != nil {
				start := observation.processStartTime.UTC()
				f.ProcessStartTime = &start
			}
			if !observation.observedAt.IsZero() {
				observedAt := observation.observedAt.UTC()
				f.ObservedAt = &observedAt
			}
			f.RawObservationID = reportKey
			f.ProcessName = observation.processName
			f.ExecutablePath = observation.processPath
			f.ProcessMetadataUnavailable = append([]string(nil), observation.processMetadataUnavailable...)
		}

		if badIPs[strings.ToLower(remoteIP)] {
			if !reported[reportKey] {
				reported[reportKey] = true
				description := "The established TCP peer IP " + remoteIP + " matched the local threat-intelligence set."
				if observation.processName != "" {
					description = "The established TCP peer IP " + remoteIP + " matched the local threat-intelligence set for process '" + observation.processName + "'."
				}
				f := core.NewFinding(moduleName, core.RiskCritical,
					"Established TCP peer IP matched local threat-intelligence set: "+remoteIP,
					description)
				f.Kind = "network.threat_intel_peer"
				f.EvidenceClass = core.EvidenceAnomaly
				f.Confidence = 95
				f.Details = mkDetails(map[string]any{"indicator_list": "tp/bad_ips.txt"})
				attachIdentity(&f)
				f.Remediation = "Verify the local intelligence entry and preserve relevant process and network evidence for investigation."
				findings = append(findings, f)
			}
			continue
		}

		torKey := reportKey + ":tor"
		if torExits[strings.ToLower(remoteIP)] && !reported[torKey] {
			reported[torKey] = true
			description := "The established TCP peer IP " + remoteIP + " appears in the local Tor exit list; this is investigative context only."
			if observation.processName != "" {
				description = "The established TCP peer IP " + remoteIP + " appears in the local Tor exit list for process '" + observation.processName + "'; this is investigative context only."
			}
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Established TCP peer IP matched Tor exit list: "+remoteIP,
				description)
			f.Kind = "network.tor_exit_peer"
			f.EvidenceClass = core.EvidenceContext
			f.Confidence = 55
			f.Details = mkDetails(map[string]any{"tor_exit_node": true, "indicator_list": "tp/tor_exits.txt"})
			attachIdentity(&f)
			f.Remediation = "Verify whether this Tor peer is expected and preserve relevant network context."
			if observation.processName != "" {
				f.Remediation = "Verify whether this process's Tor peer is expected and preserve relevant network context."
			}
			findings = append(findings, f)
		}

		if reported[reportKey] {
			continue
		}

		if dualUseProcesses[nameLower] {
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskHigh,
				fmt.Sprintf("Dual-use process has established TCP peer: %s, peer %s", observation.processName, remoteIP),
				fmt.Sprintf("An established TCP peer %s was observed for process basename %s.", remoteIP, nameLower))
			f.Kind = "network.dual_use_process_peer"
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 85
			f.Details = mkDetails(nil)
			attachIdentity(&f)
			f.Remediation = "Verify the process invocation and preserve its command-line and network evidence for investigation."
			findings = append(findings, f)
			continue
		}

		if scriptEngines[nameLower] && observation.remotePort != 443 {
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("Script engine has established TCP peer: %s, peer %s:%d", observation.processName, remoteIP, observation.remotePort),
				fmt.Sprintf("The remote peer port %d is not 443 for script engine process '%s'.", observation.remotePort, observation.processName))
			f.Kind = "network.script_engine_peer"
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 70
			f.Details = mkDetails(nil)
			attachIdentity(&f)
			f.Remediation = "Verify the script source and remote peer, and preserve relevant process and network evidence."
			findings = append(findings, f)
			continue
		}

		if observation.userPathMatched && !reported[reportKey] {
			if observation.signature.trusted && !observation.signature.revoked {
				continue
			}
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("User-location process has established TCP peer: %s, peer %s", observation.processName, remoteIP),
				"The process path matched the configured user-location marker and signature trust was not established for its established TCP peer.")
			f.Kind = "network.user_path_connection"
			f.EvidenceClass = core.EvidenceAnomaly
			f.Confidence = 55
			signatureDetails := map[string]any{"signature_status": observation.signature.status}
			switch observation.signature.status {
			case "trusted", "revoked by local revocation list", "signed but trust not established":
				signatureDetails["signature_signed"] = observation.signature.signed
				signatureDetails["signature_trusted"] = observation.signature.trusted
				signatureDetails["signature_revoked"] = observation.signature.revoked
			}
			f.Details = mkDetails(signatureDetails)
			attachIdentity(&f)
			f.Remediation = "Verify this software and its remote peer are expected, and preserve relevant evidence if they are not."
			findings = append(findings, f)
		}
	}
	return findings, nil
}
