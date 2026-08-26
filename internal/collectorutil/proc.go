// Package collectorutil holds helpers shared by collectors: process
// lookup, IP classification, path heuristics and sigpack IOC loading.
package collectorutil

import (
	"net"
	"os"
	"strings"

	"github.com/shirou/gopsutil/v4/process"
)

// ProcInfo is the minimal identity of a PID's owner process.
type ProcInfo struct {
	Name string
	Exe  string
	PID  int32
}

// GetProcessInfo resolves a PID; missing/access-denied processes yield
// "Unknown" instead of an error so scans degrade gracefully.
func GetProcessInfo(pid int32) ProcInfo {
	p, err := process.NewProcess(pid)
	if err != nil {
		return ProcInfo{Name: "Unknown", PID: pid}
	}
	name, _ := p.Name()
	exe, _ := p.Exe()
	return ProcInfo{Name: name, Exe: exe, PID: pid}
}

// IsPrivateIP reports whether ip is loopback/private/reserved/link-local.
// Unparseable input counts as private (fail-closed).
func IsPrivateIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// LoadIOCFile reads one-entry-per-line intel files from the sigpack.
// Missing files return an empty set — scanning continues without intel,
// mirroring legacy load_ioc_file behaviour.
func LoadIOCFile(baseDir, relPath string) map[string]bool {
	set := make(map[string]bool)
	if baseDir == "" {
		return set
	}
	data, err := os.ReadFile(baseDir + string(os.PathSeparator) + relPath)
	if err != nil {
		return set
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		set[strings.ToLower(line)] = true
	}
	return set
}
