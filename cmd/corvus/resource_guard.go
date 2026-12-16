package main

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
)

var errResourcePressure = errors.New("sustained endpoint resource pressure")
var errResourceMonitorUnavailable = errors.New("resource monitor unavailable")

type resourceSample struct {
	CPUPercent        float64
	ProcessCPUPercent float64
	AvailableRAM      uint64
	TotalRAM          uint64
	ProcessRAM        uint64
}

type resourcePolicy struct {
	workers       int32
	pressureSince time.Time
	lastReduction time.Time
}

func (p *resourcePolicy) advance(now time.Time, s resourceSample) (int32, bool) {
	ramLow := s.AvailableRAM < 512*1024*1024 || (s.TotalRAM > 0 && s.AvailableRAM < s.TotalRAM/20)
	pressure := (s.CPUPercent >= 90 && s.ProcessCPUPercent >= 20) ||
		(ramLow && s.ProcessRAM >= 256*1024*1024)
	if !pressure {
		p.pressureSince = time.Time{}
		p.lastReduction = time.Time{}
		p.workers = 4
		return p.workers, false
	}
	if p.workers < 1 {
		p.workers = 4
	}
	if p.pressureSince.IsZero() {
		p.pressureSince = now
		return p.workers, false
	}
	if now.Sub(p.pressureSince) >= 30*time.Second &&
		(p.lastReduction.IsZero() || now.Sub(p.lastReduction) >= 30*time.Second) {
		if p.workers > 2 {
			p.workers = 2
			p.lastReduction = now
		} else if p.workers > 1 {
			p.workers = 1
			p.lastReduction = now
		}
	}
	return p.workers, p.workers == 1 && now.Sub(p.lastReduction) >= 2*time.Minute
}

type systemSampler struct {
	previousCPU        cpu.TimesStat
	previousProcessCPU float64
	process            *process.Process
}

func newSystemSampler() (*systemSampler, error) {
	proc, err := process.NewProcess(int32(os.Getpid()))
	if err != nil {
		return nil, err
	}
	s := &systemSampler{process: proc}
	_, err = s.sample()
	return s, err
}

func (s *systemSampler) sample() (resourceSample, error) {
	var out resourceSample
	times, err := cpu.Times(false)
	if err != nil {
		return out, err
	}
	if len(times) == 0 {
		return out, errors.New("CPU counters unavailable")
	}
	vm, err := mem.VirtualMemory()
	if err != nil {
		return out, err
	}
	pt, err := s.process.Times()
	if err != nil {
		return out, err
	}
	pm, err := s.process.MemoryInfo()
	if err != nil {
		return out, err
	}
	current := times[0]
	currentProc := pt.User + pt.System
	total := current.Total() - s.previousCPU.Total()
	if total > 0 && s.previousCPU.Total() > 0 {
		out.CPUPercent = 100 * (total - (current.Idle - s.previousCPU.Idle)) / total
		out.ProcessCPUPercent = 100 * (currentProc - s.previousProcessCPU) / total
	}
	out.AvailableRAM = vm.Available
	out.TotalRAM = vm.Total
	out.ProcessRAM = pm.RSS
	s.previousCPU = current
	s.previousProcessCPU = currentProc
	return out, nil
}

// watchResources samples local OS counters only. Counter failure stops the
// scan so a full-disk run cannot continue without its resource guard.
func watchResources(ctx context.Context, workers *atomic.Int32, stop context.CancelCauseFunc, status func(string)) {
	if runtime.GOOS != "windows" {
		return
	}
	if ctx.Err() != nil {
		return
	}
	sampler, err := newSystemSampler()
	if err != nil {
		status("Resource monitor unavailable: " + err.Error())
		stop(errResourceMonitorUnavailable)
		return
	}
	policy := resourcePolicy{workers: 4}
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			sample, err := sampler.sample()
			if err != nil {
				status("Resource monitor unavailable: " + err.Error())
				stop(errResourceMonitorUnavailable)
				return
			}
			limit, abort := policy.advance(now, sample)
			if old := workers.Swap(limit); old != limit {
				status("Resource pressure: file workers adjusted to " + strconv.Itoa(int(limit)))
			}
			if abort {
				status("Resource pressure persisted at minimum load; saving partial report")
				stop(errResourcePressure)
				return
			}
		}
	}
}
