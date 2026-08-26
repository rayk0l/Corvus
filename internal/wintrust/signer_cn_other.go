//go:build !windows

package wintrust

// SignerCommonName has no non-Windows implementation yet (Authenticode
// is a Windows concept); returns "" so callers treat it as unknown.
func SignerCommonName(path string) string { return "" }

// SignerThumbprint mirrors the Windows stub contract: no thumbprint on
// non-Windows, so revocation checks never fire (all-false Result).
func SignerThumbprint(path string) string { return "" }
