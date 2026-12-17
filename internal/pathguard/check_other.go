//go:build !windows

package pathguard

// Check accepts every path outside Windows. The Windows UNC, WebDAV and
// device-namespace rules do not apply to POSIX paths, where a backslash is
// an ordinary filename character. Network filesystems mounted on Linux or
// macOS are outside this guard's scope.
func Check(string) error { return nil }
