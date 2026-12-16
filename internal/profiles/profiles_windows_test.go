//go:build windows

package profiles

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestProfileNotPresent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		loadedErr error
		want      bool
	}{
		{"deleted local profile", os.ErrNotExist, registry.ErrNotExist, true},
		{"loaded hive with missing directory", os.ErrNotExist, nil, false},
		{"profile permission denied", os.ErrPermission, registry.ErrNotExist, false},
		{"hive permission denied", os.ErrNotExist, os.ErrPermission, false},
		{"available directory", nil, registry.ErrNotExist, false},
		{"wrapped missing directory", errors.Join(os.ErrNotExist), registry.ErrNotExist, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := profileNotPresent(tc.err, tc.loadedErr); got != tc.want {
				t.Fatalf("profileNotPresent(%v, %v)=%t; want %t", tc.err, tc.loadedErr, got, tc.want)
			}
		})
	}
}
