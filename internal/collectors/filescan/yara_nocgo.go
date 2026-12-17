//go:build !windows || !yara

package filescan

// No-YARA fallback: identical surface, zero engine. The real layer exists
// only for `windows && yara` (hash-pinned yara.exe sidecar). Any other build
// gets this stub, and yaraStubFailureReason says why, so a `-tags yara` build
// on Linux/macOS reports an unsupported platform instead of failing to compile
// or pretending YARA ran.

import "context"

type yaraEngine struct{}

func loadYaraEngine(ctx context.Context, dir string, includeCommunity bool, expectedHash string) (*yaraEngine, yaraLoadStatus) {
	return nil, yaraLoadStatus{FailureReason: yaraStubFailureReason}
}

type yaraMatch struct {
	Rule      string
	Namespace string
	Tags      []string
}

type yaraScanResult struct {
	Matches       []yaraMatch
	ExitCode      int
	ExitCodes     map[string]int
	Invocations   int
	Stderr        string
	FailureReason string
}

func (e *yaraEngine) count() int { return 0 }
func (e *yaraEngine) scanFile(path string) ([]yaraMatch, error) {
	return nil, nil
}

func (e *yaraEngine) scanFileContext(ctx context.Context, path string) (yaraScanResult, error) {
	return yaraScanResult{}, nil
}
