//go:build linux

// Linux memory audit via /proc maps metadata only — no ptrace, no
// process memory reads (read-only philosophy). Mirrors the Windows
// collector's JIT allowlist + per-name dedupe behavior.
package memscan

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "memory_scanner"

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return true }

var jitAllowSubstr = []string{
	"java", "jvm", "node", "chrome", "chromium", "firefox",
	"dotnet", "mono", "electron", "v8", "code",
}

func jitLikely(procName string) bool {
	l := strings.ToLower(procName)
	for _, s := range jitAllowSubstr {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func commName(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	self := os.Getpid()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}

	type hit struct {
		name   string
		count  int
		pid    int
		seenAt time.Time // when this PID's maps were read
	}
	hits := map[int]*hit{} // keyed by pid of first sighting
	order := []int{}

	for _, ent := range ents {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid == self {
			continue
		}
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			continue // vanished or no permission — tolerated
		}
		name := commName(pid)
		seenAt := time.Now().UTC()
		for _, r := range ParseProcMaps(string(data)) {
			if !AnonRWX(r) {
				continue
			}
			if jitLikely(name) {
				continue
			}
			if _, dup := hits[pid]; !dup {
				hits[pid] = &hit{name: name, pid: pid, seenAt: seenAt}
				order = append(order, pid)
			}
			hits[pid].count++
		}
	}

	// Group by process name (legacy Sprint 7.8 dedupe).
	type group struct {
		name      string
		pids      []int
		regions   int
		extraPids []int
	}
	grouped := map[string]*group{}
	var names []string
	for _, pid := range order {
		h := hits[pid]
		g, ok := grouped[h.name]
		if !ok {
			g = &group{name: h.name}
			grouped[h.name] = g
			names = append(names, h.name)
		}
		g.pids = append(g.pids, pid)
		g.regions += h.count
	}

	findings := make([]core.Finding, 0)
	for _, n := range names {
		g := grouped[n]
		display := g.name
		if display == "" {
			display = "(unknown)"
		}
		title := fmt.Sprintf("Anonymous RWX memory in process: %s", display)
		risk := core.RiskMedium
		desc := fmt.Sprintf("%d anonymous readable-writable-executable region(s) observed in /proc maps. "+
			"JIT compilers and language runtimes commonly create these; code injection is one unverified explanation.", g.regions)
		if g.name == "" {
			risk = core.RiskInfo
			desc += " Process name unavailable — likely kernel thread."
		}
		f := core.NewFinding(moduleName, risk, title, desc)
		f.Confidence = 55
		f.Details = map[string]any{
			"name": display, "pid": g.pids[0], "regions": g.regions,
			"additional_pids": g.pids[1:], "source": "/proc/maps",
		}
		f.MitreID = "T1055"
		f.Remediation = "Investigate the process origin; capture memory forensics if unauthorized."
		// Canonical identity names the first PID of the group; the others
		// stay in additional_pids.
		first := hits[g.pids[0]]
		f.ObservedAt = &first.seenAt
		f.Details["time_semantics"] = "time /proc/<pid>/maps was read for the first listed PID"
		collectorutil.StampProcessIdentity(&f, collectorutil.LookupProcessInfo(ctx, int32(first.pid)), int32(first.pid), first.seenAt)
		findings = append(findings, f)
	}

	if len(findings) > 0 {
		sum := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("RWX scan complete: %d process(es) flagged", len(findings)),
			"Metadata-only audit of /proc/*/maps.")
		sum.Confidence = 100
		findings = append(findings, sum)
	}
	return findings, nil
}
