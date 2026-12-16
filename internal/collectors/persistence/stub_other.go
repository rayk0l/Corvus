//go:build !windows && !linux && !darwin

package persistence

import "github.com/rayk0l/corvus/internal/core"

// platformEntries is a no-op on platforms without a dedicated
// persistence implementation (BSDs and other exotic GOOS values).
func platformEntries(_ *core.Config) ([]rawEntry, error) {
	return nil, core.ErrUnsupported
}
