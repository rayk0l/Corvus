//go:build !yara

package filescan

import (
	"context"
	"testing"
)

func TestYaraStatusExplainsBuildWithoutNativeEngine(t *testing.T) {
	engine, status := loadYaraEngine(context.Background(), t.TempDir(), false, "")
	if engine != nil || status.BuildAvailable || status.Enabled {
		t.Fatalf("non-YARA build status = %+v engine=%v", status, engine)
	}
	if status.FailureReason != "binary_built_without_yara" {
		t.Fatalf("failure reason = %q", status.FailureReason)
	}
}
