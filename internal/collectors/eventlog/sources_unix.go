//go:build unix

// Shared unix source plumbing for the auth collector: tail-capped file
// reads with journalctl fallback (Linux) or log show best-effort (darwin).
package eventlog

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"time"
)

const (
	authTailCap  = 8 << 20 // 8 MiB tail cap per file
	journalTO    = 30 * time.Second
	macLogTO     = 60 * time.Second
	macLogWindow = "3d" // deliberately shorter than Linux: log show is slow
)

// authSources returns candidate file paths in priority order.
func authSources() []string {
	return []string{"/var/log/auth.log", "/var/log/secure"}
}

func readTail(path string, capBytes int64) ([]byte, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	size := st.Size()
	if size > capBytes {
		if _, err := f.Seek(-capBytes, 2); err != nil {
			return nil, true, err
		}
		size = capBytes
	}
	buf := make([]byte, size)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, true, err
	}
	return buf[:n], true, nil
}

func runSource(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, bool) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(c, name, args...).Output()
	if err != nil {
		return nil, false
	}
	return bytes.TrimSpace(out), true
}

// collectUnixFileEvents reads file sources; existed=false means no
// source file was present (caller falls back to journalctl). paths lists the
// files that were present, for the findings' source locator.
func collectUnixFileEvents() (events []AuthEvent, paths []string, existed bool) {
	events = []AuthEvent{}
	for _, p := range authSources() {
		data, ok, err := readTail(p, authTailCap)
		if !ok {
			continue
		}
		existed = true
		paths = append(paths, p)
		if err == nil {
			events = append(events, ParseAuthLog(string(data))...)
		}
	}
	return events, paths, existed
}
