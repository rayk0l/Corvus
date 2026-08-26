//go:build !windows && !linux && !darwin

package persistence

// platformEntries is a no-op on platforms without a dedicated
// persistence implementation (BSDs and other exotic GOOS values).
func platformEntries() ([]rawEntry, error) {
	return nil, nil
}
