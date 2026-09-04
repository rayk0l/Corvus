// Package ports implements the listening-port collector.
//
// Port of legacy-python/src/scanners/port_scanner.py. Signature-based
// trust skipping (WinVerifyTrust) lands in Phase 3; until then the
// collector is slightly noisier and compensates with lower Confidence.
package ports

import (
	"context"
	"fmt"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
	"github.com/shirou/gopsutil/v4/net"
)

const moduleName = "port_scanner"

// legitimatePorts are skipped entirely (OS/infra noise).
var legitimatePorts = map[int]string{
	80: "HTTP", 443: "HTTPS", 445: "SMB", 135: "RPC", 139: "NetBIOS",
	53: "DNS", 88: "Kerberos", 389: "LDAP", 636: "LDAPS", 3389: "RDP",
	5985: "WinRM", 5986: "WinRM-S", 1433: "MSSQL", 3306: "MySQL",
	5432: "PostgreSQL", 25: "SMTP", 110: "POP3", 143: "IMAP",
	587: "SMTP-S", 993: "IMAPS", 995: "POP3S", 21: "FTP", 22: "SSH",
	23: "Telnet", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 5040: "WFP",
}

var exposedServicePorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL",
	3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5985: "WinRM",
	5986: "WinRM-S",
}

// highRiskPorts are known backdoor/RAT listeners.
var highRiskPorts = map[int]string{
	4444: "Metasploit default handler", 4445: "Metasploit secondary handler",
	5555: "Android ADB / backdoor", 31337: "Back Orifice",
	31338: "Back Orifice 2", 12345: "NetBus", 12346: "NetBus",
	20034: "NetBus Pro", 27374: "SubSeven", 54321: "Back Orifice 2000",
	1604: "DarkComet", 3150: "DeepThroat", 3460: "Poison Ivy",
	5110: "ProRat", 50050: "Cobalt Strike Team Server", 1337: "Common leet port",
}

// mediumRiskPorts are suspicious but context-dependent.
var mediumRiskPorts = map[int]string{
	6666: "IRC backdoor", 6667: "IRC C2", 6668: "IRC C2", 6669: "IRC C2",
	7777: "Tini backdoor", 9999: "Common backdoor",
	65535: "Common backdoor test port", 19283: "SilverRAT",
	3333: "Crypto mining (Stratum)", 5556: "Crypto mining pool",
	14444: "XMR mining pool", 14433: "XMR mining pool",
	45700: "XMR mining pool",
}

// systemProcs are excluded from listener attribution entirely.
var systemProcs = map[string]bool{
	"svchost.exe": true, "system": true, "lsass.exe": true,
	"services.exe": true, "wininit.exe": true, "spoolsv.exe": true,
	"searchindexer.exe": true, "msdtc.exe": true, "lsm.exe": true,
	"smss.exe": true, "systemd": true, "launchd": true,
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	conns, err := net.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, fmt.Errorf("enumerate listening TCP ports: %w", err)
	}

	findings := make([]core.Finding, 0)
	reported := make(map[int]bool)

	for _, c := range conns {
		if c.Status != "LISTEN" {
			continue
		}
		port := int(c.Laddr.Port)
		if port <= 0 || reported[port] {
			continue
		}

		proc := collectorutil.GetProcessInfo(c.Pid)
		nameLower := lower(proc.Name)
		bindAddr := fmt.Sprintf("%s:%d", c.Laddr.IP, port)

		mkDetails := func() map[string]any {
			return map[string]any{
				"port": port, "bind_address": bindAddr,
				"process": proc.Name, "process_path": proc.Exe, "pid": proc.PID,
			}
		}

		// ---- Check 1: known backdoor/RAT port ----
		if desc, ok := highRiskPorts[port]; ok {
			reported[port] = true
			f := core.NewFinding(moduleName, core.RiskHigh,
				fmt.Sprintf("Backdoor port %d open: %s", port, desc),
				fmt.Sprintf("Port %d (%s) is listening. Known backdoor/RAT port.", port, desc))
			f.Confidence = 90
			f.Kind = "port.known_backdoor"
			f.Details = mkDetails()
			f.MitreID = "T1571"
			f.Remediation = fmt.Sprintf("Kill PID %d and investigate backdoor activity.", proc.PID)
			findings = append(findings, f)
			continue
		}

		// ---- Check 2: medium-risk port ----
		if desc, ok := mediumRiskPorts[port]; ok {
			reported[port] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("Suspicious port %d open: %s", port, desc),
				fmt.Sprintf("Port %d (%s) is listening.", port, desc))
			f.Confidence = 65
			f.Kind = "port.suspicious_listener"
			f.Details = mkDetails()
			f.MitreID = "T1571"
			f.Remediation = fmt.Sprintf("Investigate the process on port %d.", port)
			findings = append(findings, f)
			continue
		}

		if desc, exposed := exposedServicePorts[port]; exposed && wideBind(c.Laddr.IP) {
			reported[port] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("Externally exposed %s listener: %s", desc, bindAddr),
				fmt.Sprintf("%s is bound to all interfaces; verify firewall and business need.", desc))
			f.Kind = "port.exposed_service"
			f.Confidence = 65
			f.Details = mkDetails()
			f.MitreID = "T1049"
			f.Remediation = "Restrict the bind address and firewall scope to trusted networks."
			findings = append(findings, f)
			continue
		}

		// Noise filters (legit services, ephemeral range, system procs)
		if _, isLegit := legitimatePorts[port]; isLegit {
			continue
		}
		if port >= 49152 {
			continue
		}
		if systemProcs[nameLower] || nameLower == "" || nameLower == "unknown" {
			continue
		}

		// ---- Check 3: unsigned binary from user-writable dir listening ----
		if collectorutil.IsSuspiciousUserlandPath(proc.Exe) {
			sig := wintrust.CheckFileSignature(proc.Exe)
			if sig.Trusted && !sig.Revoked {
				continue
			}
			reported[port] = true
			f := core.NewFinding(moduleName, core.RiskMedium,
				fmt.Sprintf("User-path listener on port %d: %s", port, proc.Name),
				"Binary from a user-writable directory is listening on a port. "+
					"Verify this software is expected.")
			f.Confidence = 40 // signature check pending (Phase 3) — keep low
			f.Details = mkDetails()
			f.Kind = "port.user_path_listener"
			f.Confidence = 55
			f.Details["signature_trusted"] = sig.Trusted
			f.Details["signature_revoked"] = sig.Revoked
			f.MitreID = "T1571"
			f.Remediation = fmt.Sprintf("Investigate '%s' on port %d.", proc.Name, port)
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func wideBind(ip string) bool {
	ip = lower(ip)
	return ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "[::]"
}

func lower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
