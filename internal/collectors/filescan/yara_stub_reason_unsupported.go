//go:build !windows && yara

package filescan

// yaraStubFailureReason is reported when the yara tag was requested on a
// platform that has no YARA layer yet. Coverage stays visibly missing.
const yaraStubFailureReason = "yara_unsupported_on_platform"
