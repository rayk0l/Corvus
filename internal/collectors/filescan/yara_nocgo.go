//go:build !yara

package filescan

// No-YARA fallback: identical surface, zero engine. Build with
// `-tags yara` to enable the real layer.

import "context"

type yaraEngine struct{}

func loadYaraEngine(ctx context.Context, dir string, includeCommunity bool, expectedHash string) (*yaraEngine, yaraLoadStatus) {
	return nil, yaraLoadStatus{FailureReason: "binary_built_without_yara"}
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
