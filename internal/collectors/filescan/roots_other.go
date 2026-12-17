//go:build !windows

package filescan

func LocalFixedRoots() []string                     { return nil }
func WindowsDriveRoots() ([]string, map[string]int) { return nil, nil }
