package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestResourcePolicyThrottlesBeforeStopping(t *testing.T) {
	start := time.Unix(1000, 0)
	p := resourcePolicy{workers: 4}
	busy := resourceSample{CPUPercent: 95, ProcessCPUPercent: 30, AvailableRAM: 2 << 30}
	for _, tc := range []struct {
		after   time.Duration
		workers int32
		stop    bool
	}{
		{0, 4, false}, {25 * time.Second, 4, false}, {30 * time.Second, 2, false},
		{60 * time.Second, 1, false}, {179 * time.Second, 1, false}, {180 * time.Second, 1, true},
	} {
		workers, stop := p.advance(start.Add(tc.after), busy)
		if workers != tc.workers || stop != tc.stop {
			t.Fatalf("at %s workers=%d stop=%t", tc.after, workers, stop)
		}
	}
}

func TestResourcePolicyIgnoresUnrelatedCPUAndRecovers(t *testing.T) {
	start := time.Unix(1000, 0)
	p := resourcePolicy{workers: 4}
	unrelated := resourceSample{CPUPercent: 98, ProcessCPUPercent: 2, AvailableRAM: 2 << 30}
	for i := 0; i < 40; i++ {
		if workers, stop := p.advance(start.Add(time.Duration(i)*5*time.Second), unrelated); workers != 4 || stop {
			t.Fatal("unrelated CPU stopped scan")
		}
	}
	busy := resourceSample{CPUPercent: 95, ProcessCPUPercent: 30, AvailableRAM: 2 << 30}
	p.advance(start.Add(4*time.Minute), busy)
	if workers, _ := p.advance(start.Add(4*time.Minute+30*time.Second), busy); workers != 2 {
		t.Fatal("no throttle")
	}
	if workers, stop := p.advance(start.Add(4*time.Minute+35*time.Second), unrelated); workers != 4 || stop {
		t.Fatal("failed recovery")
	}
}

func TestResourcePolicyThrottlesForCorvusRAMPressure(t *testing.T) {
	start := time.Unix(1000, 0)
	p := resourcePolicy{workers: 4}
	lowRAM := resourceSample{CPUPercent: 20, ProcessCPUPercent: 2, TotalRAM: 16 << 30, AvailableRAM: 400 << 20, ProcessRAM: 300 << 20}
	p.advance(start, lowRAM)
	if workers, stop := p.advance(start.Add(30*time.Second), lowRAM); workers != 2 || stop {
		t.Fatalf("RAM pressure workers=%d stop=%t", workers, stop)
	}
	lowRAM.ProcessRAM = 100 << 20
	if workers, stop := p.advance(start.Add(35*time.Second), lowRAM); workers != 4 || stop {
		t.Fatal("unrelated RAM pressure stopped scan")
	}
}

func TestScanStopReasonPreservesCause(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{errResourcePressure, "resource_pressure"},
		{errResourceMonitorUnavailable, "resource_monitor_unavailable"},
		{context.DeadlineExceeded, "timeout"},
	} {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(tc.cause)
		if got := scanStopReason(ctx, context.Background()); got != tc.want {
			t.Fatalf("cause=%v got=%q", tc.cause, got)
		}
	}
	base, cancel := context.WithCancel(context.Background())
	ctx := base
	cancel()
	if got := scanStopReason(ctx, base); got != "user_cancel" {
		t.Fatalf("cancel got=%q", got)
	}
}

func TestWindowsResourceSamplerReadsLocalCounters(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows resource monitor")
	}
	s, err := newSystemSampler()
	if err != nil {
		t.Fatal(err)
	}
	reading, err := s.sample()
	if err != nil || reading.AvailableRAM == 0 || reading.ProcessRAM == 0 {
		t.Fatalf("sample=%+v err=%v", reading, err)
	}
}

func TestConsoleProgressIsMeasuredAndPlainWhenRedirected(t *testing.T) {
	var out bytes.Buffer
	c := newConsole(&out)
	c.fileProgress(core.FileProgress{Phase: "discovery", Discovered: 5000})
	c.fileProgress(core.FileProgress{Phase: "analysis", Completed: 0, Total: 200})
	c.fileProgress(core.FileProgress{Phase: "analysis", Completed: 100, Total: 200})
	c.fileProgress(core.FileProgress{Phase: "analysis", Completed: 50, Total: 200})
	c.fileProgress(core.FileProgress{Phase: "analysis", Completed: 200, Total: 200})
	c.fileProgress(core.FileProgress{Phase: "analysis", Total: 0})
	s := out.String()
	if strings.Contains(s, "\x1b[") || strings.Contains(s, "50/200") || !strings.Contains(s, "100/200 complete (50.0% done") || !strings.Contains(s, "200/200 complete (100.0% done") || !strings.Contains(s, "no candidate files; phase complete") {
		t.Fatalf("progress=%q", s)
	}
}

func TestPreflightOutputDir(t *testing.T) {
	root := t.TempDir()
	path, err := preflightOutputDir(filepath.Join(root, "reports"))
	if err != nil || !filepath.IsAbs(path) {
		t.Fatalf("path=%q err=%v", path, err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := preflightOutputDir(file); err == nil {
		t.Fatal("accepted file as report directory")
	}
}
