//go:build windows

package cred

import (
	"bytes"
	"context"

	"github.com/rayk0l/corvus/internal/collectorutil"
)

// execOut runs a System32 command returning stdout with lossy decoding
// (cp-safe on Turkish Windows).
func execOut(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := collectorutil.SystemCommand(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}
