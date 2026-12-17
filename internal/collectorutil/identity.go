package collectorutil

import (
	"sort"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

// StampProcessIdentity sets a finding's canonical process fields from an
// observed PID and its resolved metadata.
//
// PID + start time identify a process instance, so the start time, name and
// executable path are bound only when proc describes this PID and its start
// time is not after identityNotAfter (the moment the source observation was
// taken). A later start means the PID may have been reused after the
// observation; the gap is then recorded in ProcessMetadataUnavailable rather
// than attributing the observation to a different process.
func StampProcessIdentity(f *core.Finding, proc ProcInfo, pid int32, identityNotAfter time.Time) {
	if pid <= 0 {
		f.ProcessMetadataUnavailable = appendMissingToken(f.ProcessMetadataUnavailable, "process_identity")
		return
	}
	pidCopy := pid
	f.ProcessID = &pidCopy
	unavailable := append(append([]string(nil), f.ProcessMetadataUnavailable...), proc.ProcessMetadataUnavailable...)
	switch {
	case proc.PID == pid && proc.StartTime != nil && !proc.StartTime.After(identityNotAfter):
		start := proc.StartTime.UTC()
		f.ProcessStartTime = &start
		f.ProcessName = proc.Name
		f.ExecutablePath = proc.Exe
	case proc.PID != pid || proc.StartTime != nil:
		unavailable = appendMissingToken(unavailable, "process_identity")
	default:
		unavailable = appendMissingToken(unavailable, "process_start_time")
	}
	sort.Strings(unavailable)
	f.ProcessMetadataUnavailable = dedupeSorted(unavailable)
}

func appendMissingToken(values []string, want string) []string {
	for _, value := range values {
		if value == want {
			return values
		}
	}
	return append(values, want)
}

func dedupeSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}
