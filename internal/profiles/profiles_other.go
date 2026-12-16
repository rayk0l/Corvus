//go:build !windows

package profiles

import (
	"context"
	"github.com/rayk0l/corvus/internal/core"
)

func Discover(context.Context) ([]core.UserProfile, error) { return nil, nil }
