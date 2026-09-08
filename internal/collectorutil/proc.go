// Package collectorutil holds helpers shared by collectors: process
// lookup, IP classification, path heuristics and sigpack IOC loading.
package collectorutil

import (
	"context"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// ProcInfo is the minimal identity of a PID's owner process.
type ProcInfo struct {
	Name                       string
	Exe                        string
	PID                        int32
	StartTime                  *time.Time
	ProcessMetadataUnavailable []string
}

type procMetadata interface {
	Name(context.Context) (string, error)
	Exe(context.Context) (string, error)
	CreateTime(context.Context) (int64, error)
}

type procFactory func(context.Context, int32) (procMetadata, error)

type systemProcMetadata struct{ process *process.Process }

func (p systemProcMetadata) Name(ctx context.Context) (string, error) {
	return p.process.NameWithContext(ctx)
}

func (p systemProcMetadata) Exe(ctx context.Context) (string, error) {
	return p.process.ExeWithContext(ctx)
}

func (p systemProcMetadata) CreateTime(ctx context.Context) (int64, error) {
	return p.process.CreateTimeWithContext(ctx)
}

func newSystemProcMetadata(ctx context.Context, pid int32) (procMetadata, error) {
	p, err := process.NewProcessWithContext(ctx, pid)
	if err != nil {
		return nil, err
	}
	return systemProcMetadata{process: p}, nil
}

// GetProcessInfo resolves a PID; missing/access-denied processes yield
// "Unknown" instead of an error so scans degrade gracefully.
func GetProcessInfo(pid int32) ProcInfo {
	info := LookupProcessInfo(context.Background(), pid)
	if info.Name == "" {
		info.Name = "Unknown"
	}
	return info
}

// LookupProcessInfo resolves independently available process metadata without
// substituting values for fields that could not be observed.
func LookupProcessInfo(ctx context.Context, pid int32) ProcInfo {
	return lookupProcessInfo(ctx, pid, newSystemProcMetadata)
}

func lookupProcessInfo(ctx context.Context, pid int32, factory procFactory) ProcInfo {
	info := ProcInfo{PID: pid}
	p, err := factory(ctx, pid)
	if err != nil {
		info.ProcessMetadataUnavailable = []string{"executable_path", "process_name", "process_start_time"}
		return info
	}
	if startMS, err := p.CreateTime(ctx); err == nil && startMS > 0 {
		start := time.UnixMilli(startMS).UTC()
		info.StartTime = &start
	} else {
		info.ProcessMetadataUnavailable = append(info.ProcessMetadataUnavailable, "process_start_time")
	}
	if name, err := p.Name(ctx); err == nil && name != "" {
		info.Name = name
	} else {
		info.ProcessMetadataUnavailable = append(info.ProcessMetadataUnavailable, "process_name")
	}
	if exe, err := p.Exe(ctx); err == nil && exe != "" {
		info.Exe = exe
	} else {
		info.ProcessMetadataUnavailable = append(info.ProcessMetadataUnavailable, "executable_path")
	}
	if info.StartTime != nil {
		fresh, err := factory(ctx, pid)
		if err != nil {
			info.Name, info.Exe, info.StartTime = "", "", nil
			info.ProcessMetadataUnavailable = append(info.ProcessMetadataUnavailable, "process_identity")
		} else if verifiedMS, err := fresh.CreateTime(ctx); err != nil || verifiedMS <= 0 ||
			!info.StartTime.Equal(time.UnixMilli(verifiedMS).UTC()) {
			info.Name, info.Exe, info.StartTime = "", "", nil
			info.ProcessMetadataUnavailable = append(info.ProcessMetadataUnavailable, "process_identity")
		}
	}
	sort.Strings(info.ProcessMetadataUnavailable)
	return info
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
