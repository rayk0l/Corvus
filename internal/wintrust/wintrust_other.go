//go:build !windows

// Package wintrust: non-Windows stub. Authenticode verification is a
// Windows concept; other platforms report unsigned so collectors keep
// their heuristic-only behaviour until platform equivalents land
// (Linux: package-manager db / macOS: codesign).
package wintrust

// Result summarises a signature verdict.
type Result struct {
	Signed  bool
	Trusted bool
	Revoked bool // always false on non-Windows
	// NotAccessed mirrors the Windows field; it is never set here.
	NotAccessed string
}

// CheckFileSignature is a stub on non-Windows platforms.
func CheckFileSignature(path string) Result { return Result{} }
