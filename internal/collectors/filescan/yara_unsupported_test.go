//go:build !windows && yara

package filescan

import (
	"context"
	"testing"
)

func TestYaraTagOnUnsupportedPlatformReportsMissingCoverage(t *testing.T) {
	engine, status := loadYaraEngine(context.Background(), t.TempDir(), false, "")
	if engine != nil || status.BuildAvailable || status.Enabled {
		t.Fatalf("unsupported-platform YARA status = %+v engine=%v", status, engine)
	}
	if status.FailureReason != "yara_unsupported_on_platform" {
		t.Fatalf("failure reason = %q", status.FailureReason)
	}
}
