//go:build windows

package cred

import (
	"bytes"
	"context"
	"os/exec"
)

// execOut runs a command returning stdout with lossy decoding
// (cp-safe on Turkish Windows).
func execOut(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}
