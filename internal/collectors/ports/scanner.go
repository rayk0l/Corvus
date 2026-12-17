// Package ports implements the listening-port collector.
//
// Port of legacy-python/src/scanners/port_scanner.py. Signature-based
// trust skipping (WinVerifyTrust) lands in Phase 3; until then the
// collector is slightly noisier and compensates with lower Confidence.
package ports

import (
	"context"
	"fmt"
	"time"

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

// These numbers are only a review list; a port cannot identify its owner.
var highRiskPorts = map[int]bool{
	4444: true, 4445: true, 5555: true, 31337: true,
	31338: true, 12345: true, 12346: true, 20034: true,
	27374: true, 54321: true, 1604: true, 3150: true,
	3460: true, 5110: true, 50050: true, 1337: true,
}

var mediumRiskPorts = map[int]bool{
	6666: true, 6667: true, 6668: true, 6669: true,
	7777: true, 9999: true, 65535: true, 19283: true,
	3333: true, 5556: true, 14444: true, 14433: true,
	45700: true,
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

func wideBoundServiceFinding(service, bindAddress string, details map[string]any) core.Finding {
	f := core.NewFinding(moduleName, core.RiskMedium,
		fmt.Sprintf("Wide-bound %s listener: %s", service, bindAddress),
		fmt.Sprintf("%s is bound to all local interfaces. External reachability was not tested; verify firewall scope and business need.", service))
	f.Kind = "port.exposed_service"
	f.EvidenceClass = core.EvidenceExposure
	f.Confidence = 65
	f.Details = details
	f.MitreID = ""
	f.Remediation = "Verify firewall and network-path exposure, and document whether the observed bind scope is expected."
	return f
}

func associatedPortFinding(port int, details map[string]any) core.Finding {
	f := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("Listener on review-list port: %d", port),
		fmt.Sprintf("A TCP listener was observed on port %d. The port number does not identify the software or its purpose.", port))
	f.Kind = "port.listener_review_list"
	f.EvidenceClass = core.EvidenceContext
	f.Confidence = 80
	f.Details = details
	f.MitreID = ""
	f.Remediation = "Verify the owning process identity, executable provenance, bind scope, and whether this listener is expected; preserve supporting evidence before response action."
	return f
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	snapshotStartedAt := time.Now().UTC()
	conns, err := net.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, fmt.Errorf("enumerate listening TCP ports: %w", err)
	}
	observedAt := time.Now().UTC()

	findings := make([]core.Finding, 0)
	reported := make(map[int]bool)
	emit := func(f core.Finding, observed collectorutil.ProcInfo, pid int32) {
		stampListenerObservation(&f, observed, pid, snapshotStartedAt, observedAt,
			fmt.Sprintf("port:%06d", len(findings)+1))
		findings = append(findings, f)
	}

	for _, c := range conns {
		if c.Status != "LISTEN" {
			continue
		}
		port := int(c.Laddr.Port)
		if port <= 0 || reported[port] {
			continue
		}

		observed := collectorutil.LookupProcessInfo(ctx, c.Pid)
		proc := observed
		if proc.Name == "" {
			proc.Name = "Unknown"
		}
		nameLower := lower(proc.Name)
		bindAddr := fmt.Sprintf("%s:%d", c.Laddr.IP, port)

		mkDetails := func() map[string]any {
			return map[string]any{
				"port": port, "bind_address": bindAddr,
				"process": proc.Name, "process_path": proc.Exe, "pid": proc.PID,
			}
		}

		// ---- Check 1: listener on a port worth reviewing ----
		if highRiskPorts[port] {
			reported[port] = true
			emit(associatedPortFinding(port, mkDetails()), observed, c.Pid)
			continue
		}

		// ---- Check 2: medium-risk port ----
		if mediumRiskPorts[port] {
			reported[port] = true
			f := core.NewFinding(moduleName, core.RiskInfo,
				fmt.Sprintf("Listener on review-list port: %d", port),
				fmt.Sprintf("A TCP listener was observed on port %d. Verify the owning process and expected service.", port))
			f.Confidence = 80
			f.EvidenceClass = core.EvidenceContext
			f.Kind = "port.listener_review_list"
			f.Details = mkDetails()
			f.Remediation = fmt.Sprintf("Verify the owning process and purpose of the listener on port %d.", port)
			emit(f, observed, c.Pid)
			continue
		}

		if desc, exposed := exposedServicePorts[port]; exposed && wideBind(c.Laddr.IP) {
			reported[port] = true
			emit(wideBoundServiceFinding(desc, bindAddr, mkDetails()), observed, c.Pid)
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
			if sig.NotAccessed != "" {
				f.Details["signature_status"] = "not verified: " + sig.NotAccessed
			} else {
				f.Details["signature_trusted"] = sig.Trusted
				f.Details["signature_revoked"] = sig.Revoked
			}
			f.MitreID = "T1571"
			f.Remediation = fmt.Sprintf("Investigate '%s' on port %d.", proc.Name, port)
			emit(f, observed, c.Pid)
		}
	}
	return findings, nil
}

// stampListenerObservation adds the canonical observation fields network
// findings already carry. observed_at is the socket-table snapshot time, not
// when the listener started. Process identity binding follows
// collectorutil.StampProcessIdentity.
func stampListenerObservation(f *core.Finding, proc collectorutil.ProcInfo, pid int32, snapshotStartedAt, observedAt time.Time, rawID string) {
	observed := observedAt.UTC()
	f.ObservedAt = &observed
	f.RawObservationID = rawID
	if f.Details == nil {
		f.Details = map[string]any{}
	}
	f.Details["time_semantics"] = "listening-socket table snapshot time; not the listener start time"
	collectorutil.StampProcessIdentity(f, proc, pid, snapshotStartedAt)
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
