//go:build !yara

package filescan

// No-YARA fallback: identical surface, zero engine. Build with
// `-tags yara` to enable the real layer.

type yaraEngine struct{}

func newYaraEngine(dir string, includeCommunity bool) *yaraEngine { return nil }

type yaraMatch struct {
	Rule      string
	Namespace string
	Tags      []string
}

func (e *yaraEngine) count() int                       { return 0 }
func (e *yaraEngine) scanFile(path string) []yaraMatch { return nil }
