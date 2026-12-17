//go:build windows

// Package memscan implements process-memory RWX region analysis via
// VirtualQueryEx. Port of legacy memory_scanner.py core logic with
// signature-aware downgrades (wintrust) and per-name dedupe.
package memscan

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "memory_scanner"

const (
	processVMRead        = 0x0010
	processQueryInfo     = 0x0400
	memCommit            = 0x1000
	pageExecuteReadWrite = 0x40
	pageExecuteWriteCopy = 0x80
	minRWXSize           = 4096
	largeRWXThreshold    = 1 << 20 // 1 MB
)

var (
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess = kernel32.NewProc("OpenProcess")
	procVirtualQEx  = kernel32.NewProc("VirtualQueryEx")
	procCloseHandle = kernel32.NewProc("CloseHandle")
	procGetModuleFN = kernel32.NewProc("K32GetModuleFileNameExW")
	psapi           = syscall.NewLazyDLL("psapi.dll")
)

type mbi struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
}

// jitProcesses legitimately use RWX (JIT/V8/.NET/Java/games).
var jitProcesses = map[string]bool{
	"chrome.exe": true, "brave.exe": true, "msedge.exe": true,
	"opera.exe": true, "vivaldi.exe": true, "msedgewebview2.exe": true,
	"chromium.exe": true, "code.exe": true, "cursor.exe": true,
	"claude.exe": true, "discord.exe": true, "slack.exe": true,
	"teams.exe": true, "msteams.exe": true, "notion.exe": true,
	"spotify.exe": true, "figma.exe": true, "obsidian.exe": true,
	"whatsapp.exe": true, "telegram.exe": true, "signal.exe": true,
	"postman.exe": true, "bitwarden.exe": true,
	"powershell.exe": true, "pwsh.exe": true, "dotnet.exe": true,
	"java.exe": true, "javaw.exe": true, "node.exe": true,
	"firefox.exe": true,
	"steam.exe":   true, "steamwebhelper": true,
	"epicgameslauncher.exe": true,
}

// knownRWXServices are expected small-RWX owners → INFO.
var knownRWXServices = map[string]bool{
	"audiodg.exe": true, "intelaudioservice.exe": true,
	"wavesaudioservice.exe": true, "realtekaudioservice.exe": true,
	"nahimicservice.exe": true,
}

type procHandle struct {
	h    syscall.Handle
	path string
	name string
	pid  uint32
}

type rwxInterpretation struct {
	titlePrefix string
	risk        core.RiskLevel
	class       core.EvidenceClass
	confidence  int
}

func classifyRWX(name, path string, count int, totalSize uintptr, hasLarge, trusted bool) rwxInterpretation {
	lower := strings.ToLower(name)
	if ((jitProcesses[lower] || knownRWXServices[lower]) && expectedInstallPath(path)) ||
		(trusted && expectedInstallPath(path)) {
		return rwxInterpretation{"RWX memory context", core.RiskInfo, core.EvidenceContext, 25}
	}
	if hasLarge || count >= 20 || totalSize >= 4<<20 {
		return rwxInterpretation{"Unusual RWX memory", core.RiskHigh, core.EvidenceAnomaly, 60}
	}
	return rwxInterpretation{"RWX memory observation", core.RiskMedium, core.EvidenceAnomaly, 45}
}

func openProcess(pid uint32) *procHandle {
	h, _, _ := procOpenProcess.Call(
		uintptr(processQueryInfo|processVMRead), 0, uintptr(pid))
	if h == 0 {
		return nil
	}
	p := &procHandle{h: syscall.Handle(h), pid: pid}
	const maxLen = 1024
	buf := make([]uint16, maxLen)
	n := uint32(maxLen)
	if r, _, _ := psapi.NewProc("GetModuleFileNameExW").Call(
		h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(n),
	); r > 0 {
		p.path = syscall.UTF16ToString(buf[:r])
	}
	if i := strings.LastIndexByte(p.path, '\\'); i >= 0 && i+1 < len(p.path) {
		p.name = p.path[i+1:]
	} else {
		p.name = fmt.Sprintf("pid-%d", pid)
	}
	return p
}

func (p *procHandle) close() { procCloseHandle.Call(uintptr(p.h)) }

// rwxStats summarises one process's RWX regions.
func (p *procHandle) rwxStats(ctx context.Context) (count int, totalSize uintptr, hasLarge bool, err error) {
	var addr uintptr
	for {
		if err := ctx.Err(); err != nil {
			return count, totalSize, hasLarge, err
		}
		var m mbi
		size, _, _ := procVirtualQEx.Call(
			uintptr(p.h), addr,
			uintptr(unsafe.Pointer(&m)), unsafe.Sizeof(m),
		)
		if size == 0 {
			break
		}
		if m.State == memCommit &&
			(m.Protect == pageExecuteReadWrite || m.Protect == pageExecuteWriteCopy) &&
			m.RegionSize >= minRWXSize {
			count++
			totalSize += m.RegionSize
			if m.RegionSize >= largeRWXThreshold {
				hasLarge = true
			}
		}
		next := addr + m.RegionSize
		if next <= addr { // overflow guard
			break
		}
		addr = next
	}
	return count, totalSize, hasLarge, nil
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot, err := createSnapshot()
	if err != nil {
		return nil, fmt.Errorf("create process snapshot: %w", err)
	}
	defer syscall.CloseHandle(snapshot)

	findings := make([]core.Finding, 0)
	type groupKey struct{ title, nameLower string }
	grouped := make(map[groupKey]*core.Finding)
	selfPID := uint32(os.Getpid())

	for {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		var entry processEntry32
		entry.Size = uint32(unsafe.Sizeof(entry))
		r, _, _ := procNext.Call(uintptr(snapshot), uintptr(unsafe.Pointer(&entry)))
		if r == 0 {
			break
		}
		pid := entry.ProcessID
		if pid == 0 || pid == 4 || pid == selfPID {
			continue
		}
		name := syscall.UTF16ToString(entry.ExeFile[:])
		if systemProcs[strings.ToLower(name)] {
			continue
		}

		proc := openProcess(pid)
		if proc == nil {
			continue // access denied — skip
		}

		lower := strings.ToLower(name)
		count, size, large, err := proc.rwxStats(ctx)
		proc.close()
		observedAt := time.Now().UTC() // region walk finished for this PID
		if err != nil {
			return findings, err
		}

		if count < 5 && !large {
			continue
		}
		sig := wintrust.CheckFileSignature(proc.path)
		classification := classifyRWX(name, proc.path, count, size, large, sig.Trusted)

		f := core.NewFinding(moduleName, classification.risk,
			fmt.Sprintf("%s: %s (PID %d)", classification.titlePrefix, name, pid),
			fmt.Sprintf("Process has %d RWX memory regions (%.1f KB)%s.",
				count, float64(size)/1024,
				map[bool]string{true: ", including a LARGE (>1MB) region", false: ""}[large]))
		f.EvidenceClass = classification.class
		f.Confidence = classification.confidence
		f.Details = map[string]any{
			"process": name, "pid": pid, "path": proc.path,
			"rwx_regions":     count,
			"rwx_total_bytes": uint64(size),
			"has_large_rwx":   large,
		}
		if sig.NotAccessed != "" {
			f.Details["signature_status"] = "not verified: " + sig.NotAccessed
		}
		f.MitreID = ""
		f.Remediation = "Review process provenance and corroborate with content or injection-specific evidence."
		f.ObservedAt = &observedAt
		f.Details["time_semantics"] = "end of the memory-region walk for this PID"
		collectorutil.StampProcessIdentity(&f, collectorutil.LookupProcessInfo(ctx, int32(pid)), int32(pid), observedAt)

		key := groupKey{classification.titlePrefix + name, lower}
		if first, dup := grouped[key]; dup {
			existing, _ := first.Details["additional_pids"].([]uint32)
			if existing == nil {
				existing = []uint32{}
			}
			first.Details["additional_pids"] = append(existing, pid)
			continue
		}
		grouped[key] = &f
		findings = append(findings, f)
	}
	if err := ctx.Err(); err != nil {
		return findings, err
	}
	fmt.Printf("  [i] %d RWX finding(s)\n", len(findings))
	return findings, nil
}

func expectedInstallPath(path string) bool {
	l := strings.ToLower(path)
	return strings.HasPrefix(l, `c:\windows\`) ||
		strings.HasPrefix(l, `c:\program files\`) ||
		strings.HasPrefix(l, `c:\program files (x86)\`)
}

var systemProcs = map[string]bool{
	"system": true, "registry": true, "smss.exe": true, "csrss.exe": true,
	"wininit.exe": true, "services.exe": true, "lsass.exe": true,
	"svchost.exe": true, "winlogon.exe": true,
}
