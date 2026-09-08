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
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
	"github.com/shirou/gopsutil/v4/net"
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

type Scanner struct{}

type signatureObservation struct {
	signed  bool
	trusted bool
	revoked bool
	status  string
}

type connectionObservation struct {
	status          string
	remoteIP        string
	remotePort      int
	processName     string
	processPath     string
	pid             int32
	userPathMatched bool
	signature       signatureObservation
}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	badIPs := collectorutil.LoadIOCFile(cfg.SigpackDir, "tp/bad_ips.txt")
	torExits := collectorutil.LoadIOCFile(cfg.SigpackDir, "tp/tor_exits.txt")

	conns, err := net.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, fmt.Errorf("enumerate TCP connections: %w", err)
	}

	observations := make([]connectionObservation, 0, len(conns))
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

		proc := collectorutil.GetProcessInfo(c.Pid)
		observation := connectionObservation{
			status:      c.Status,
			remoteIP:    remoteIP,
			remotePort:  int(c.Raddr.Port),
			processName: proc.Name,
			processPath: proc.Exe,
			pid:         proc.PID,
		}
		observation.userPathMatched = collectorutil.IsSuspiciousUserlandPath(proc.Exe)
		if observation.userPathMatched {
			observation.signature = observeSignature(wintrust.CheckFileSignature(proc.Exe))
		}
		observations = append(observations, observation)
	}
	return analyseConnections(observations, badIPs, torExits), nil
}

func observeSignature(result wintrust.Result) signatureObservation {
	status := "unsigned or verification unavailable"
	if runtime.GOOS != "windows" {
		status = "unsupported"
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
	findings := make([]core.Finding, 0)
	reported := make(map[string]bool)

	for _, observation := range observations {
		if observation.status != "ESTABLISHED" || observation.remotePort == 0 {
			continue
		}
		remoteIP := observation.remoteIP
		if remoteIP == "" || remoteIP == "<nil>" || collectorutil.IsPrivateIP(remoteIP) {
			continue
		}

		nameLower := strings.ToLower(observation.processName)
		reportKey := nameLower + ":" + remoteIP
		mkDetails := func(extra map[string]any) map[string]any {
			details := map[string]any{
				"remote_ip":    remoteIP,
				"remote_port":  observation.remotePort,
				"process":      observation.processName,
				"process_path": observation.processPath,
				"pid":          observation.pid,
			}
			for key, value := range extra {
				details[key] = value
			}
			return details
		}

		if badIPs[strings.ToLower(remoteIP)] {
			if !reported[reportKey] {
				reported[reportKey] = true
				f := core.NewFinding(moduleName, core.RiskCritical,
					"Established TCP peer IP matched local threat-intelligence set: "+remoteIP,
					"The established TCP peer IP "+remoteIP+" matched the local threat-intelligence set for process '"+observation.processName+"'.")
				f.Kind = "network.threat_intel_peer"
				f.EvidenceClass = core.EvidenceAnomaly
				f.Confidence = 95
				f.Details = mkDetails(nil)
				f.Remediation = "Verify the local intelligence entry and preserve relevant process and network evidence for investigation."
				findings = append(findings, f)
			}
			continue
		}

		torKey := "tor:" + remoteIP
		if torExits[strings.ToLower(remoteIP)] && !reported[torKey] {
			reported[torKey] = true
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Established TCP peer IP matched Tor exit list: "+remoteIP,
				"The established TCP peer IP "+remoteIP+" appears in the local Tor exit list for process '"+observation.processName+"'; this is investigative context only.")
			f.Kind = "network.tor_exit_peer"
			f.EvidenceClass = core.EvidenceContext
			f.Confidence = 55
			f.Details = mkDetails(map[string]any{"tor_exit_node": true})
			f.Remediation = "Verify whether this process's Tor peer is expected and preserve relevant network context."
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
			f.Remediation = "Verify this software and its remote peer are expected, and preserve relevant evidence if they are not."
			findings = append(findings, f)
		}
	}
	return findings
}
