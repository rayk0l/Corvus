// Package network implements the established-connection collector.
//
// Port of legacy-python/src/scanners/network_scanner.py. IOC sets load
// from sigpack/tp/ when present (Phase 5 feed lands here); without a
// sigpack the collector still performs behaviour-based checks.
package network

import (
	"context"
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
	"github.com/shirou/gopsutil/v4/net"
)

const moduleName = "network_scanner"

// inherentlySuspicious system binaries that should never call out.
var inherentlySuspicious = map[string]bool{
	"mshta.exe": true, "regsvr32.exe": true, "certutil.exe": true,
	"bitsadmin.exe": true, "msiexec.exe": true, "rundll32.exe": true,
}

// scriptEngines are suspicious on any non-HTTPS port.
var scriptEngines = map[string]bool{
	"wscript.exe": true, "cscript.exe": true,
}

type Scanner struct{}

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

	findings := make([]core.Finding, 0)
	reported := make(map[string]bool)

	for _, c := range conns {
		select {
		case <-ctx.Done():
			return findings, ctx.Err()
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
		nameLower := strings.ToLower(proc.Name)
		reportKey := nameLower + ":" + remoteIP

		mkDetails := func(extra map[string]any) map[string]any {
			d := map[string]any{
				"remote_ip":    remoteIP,
				"remote_port":  int(c.Raddr.Port),
				"process":      proc.Name,
				"process_path": proc.Exe,
				"pid":          proc.PID,
			}
			for k, v := range extra {
				d[k] = v
			}
			return d
		}

		// ---- Check 1: known malicious IP ----
		if badIPs[strings.ToLower(remoteIP)] && !reported[reportKey] {
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskCritical,
				"Connection to known malicious IP: "+remoteIP,
				"Process '"+proc.Name+"' is connected to a known C2/malicious IP.")
			f.Kind = "network.malicious_ip"
			f.Confidence = 95
			f.Details = mkDetails(nil)
			f.MitreID = "T1071"
			f.Remediation = "Kill the process; block the IP at the firewall; investigate compromise."
			findings = append(findings, f)
			continue
		}

		// ---- Check 1b: Tor exit node (audit only) ----
		torKey := "tor:" + remoteIP
		if torExits[strings.ToLower(remoteIP)] && !reported[torKey] {
			reported[torKey] = true
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Connection to Tor exit node: "+remoteIP,
				"Process '"+proc.Name+"' is connected to a known Tor exit node. "+
					"Not inherently malicious but may indicate anonymised C2 or exfiltration.")
			f.Confidence = 55
			f.Details = mkDetails(map[string]any{"tor_exit_node": true})
			f.MitreID = "T1090.003"
			f.Remediation = "Investigate why this process talks to Tor."
			findings = append(findings, f)
		}

		if reported[reportKey] {
			continue
		}

		// ---- Check 2: LOLBin with external connection ----
		if inherentlySuspicious[nameLower] {
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskHigh,
				fmt.Sprintf("Suspicious process with network: %s -> %s", proc.Name, remoteIP),
				proc.Name+" should not be making outbound connections. Possible LOLBin abuse.")
			f.Confidence = 85
			f.Details = mkDetails(nil)
			f.MitreID = "T1218"
			f.Remediation = "Kill the process; investigate why this system binary calls out."
			findings = append(findings, f)
			continue
		}

		// ---- Check 3: script engine on non-HTTPS port ----
		if scriptEngines[nameLower] && int(c.Raddr.Port) != 443 {
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("Script engine outbound: %s -> %s:%d", proc.Name, remoteIP, c.Raddr.Port),
				"Script engine connecting on non-HTTPS port.")
			f.Confidence = 70
			f.Details = mkDetails(nil)
			f.MitreID = "T1059.005"
			f.Remediation = "Kill the process; investigate the script source and target."
			findings = append(findings, f)
			continue
		}

		// ---- Check 4: unsigned binary from user path (Phase 3 adds signature check) ----
		if collectorutil.IsSuspiciousUserlandPath(proc.Exe) && !reported[reportKey] {
			sig := wintrust.CheckFileSignature(proc.Exe)
			if sig.Trusted && !sig.Revoked {
				continue
			}
			reported[reportKey] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("User-path process with network: %s -> %s", proc.Name, remoteIP),
				"Binary from a user-writable directory has an external connection.")
			f.Kind = "network.user_path_connection"
			f.Confidence = 55
			f.Details = mkDetails(map[string]any{
				"signature_trusted": sig.Trusted,
				"signature_revoked": sig.Revoked,
			})
			f.MitreID = "T1036"
			f.Remediation = "Verify this software is expected."
			findings = append(findings, f)
		}
	}
	return findings, nil
}
