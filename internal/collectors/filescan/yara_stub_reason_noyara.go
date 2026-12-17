//go:build !yara

package filescan

// yaraStubFailureReason is reported when the binary was built without the
// yara tag at all.
const yaraStubFailureReason = "binary_built_without_yara"
