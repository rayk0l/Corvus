//go:build windows && yara

package filescan

// YARA detection layer — enabled with `-tags yara` (requires libyara +
// pkg-config environment; see docs/build notes).
//
// Resilience model: libyara's compiler is poisoned by the first parse
// error (a single YARA-4.x-incompatible community rule would otherwise
// take down the whole engine). Rules are therefore compiled in
// chunks — one compiler accumulates files until one fails; that
// compiler is finalized into a scanner and a fresh one starts. The
// engine holds multiple independent scanners and every file on disk is
// scanned against each of them.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	yara "github.com/hillu/go-yara/v4"
)

type yaraSet struct {
	scanner *yara.Scanner
	files   int
}

// yaraChunkSize bounds how many rule files share one compiler: a
// poisoned compiler costs at most chunkSize-1 otherwise-valid files,
// and keeps the number of scanner sets small enough for fast scans.
const yaraChunkSize = 64

type yaraEngine struct {
	sets  []yaraSet
	ruleN int // files loaded (legacy-compatible metric)
}

var nsSanitizer = strings.NewReplacer("\\", "_", "/", "_", ".", "_")

// newYaraEngine compiles the .yar/.yara tree under dir. The community/
// subtree — where --update-iocs drops third-party rule packs — is
// skipped unless includeCommunity is set. Returns nil when nothing
// loads; individual broken rules never take the engine down.
func newYaraEngine(dir string, includeCommunity bool) *yaraEngine {
	if dir == "" {
		return nil
	}
	var files []string
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if !includeCommunity && d.Name() == "community" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".yar") || strings.HasSuffix(p, ".yara") {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	if len(files) == 0 {
		return nil
	}

	e := &yaraEngine{}
	cur, cerr := newCompiler()
	if cerr != nil {
		return nil
	}
	// planned flush: compiler is healthy, harvest its rules into a set
	harvest := func() {
		if s := finishCompiler(cur); s != nil {
			e.sets = append(e.sets, *s)
			e.ruleN += s.files
		}
		cur = nil
	}

	for _, p := range files {
		if cur == nil { // NewCompiler failed and stayed down
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			rel = filepath.Base(p)
		}
		ns := nsSanitizer.Replace(strings.TrimSuffix(rel, filepath.Ext(rel)))
		err = cur.c.AddFile(f, ns)
		f.Close()
		if err != nil {
			// libyara compilers are poisoned by any parse error and
			// cannot be harvested — discard this chunk's tail work is
			// bounded by yaraChunkSize; start a fresh compiler.
			cur = nil
			cur, _ = newCompiler()
			continue
		}
		cur.files++
		if cur.files >= yaraChunkSize {
			harvest()
			cur, _ = newCompiler()
		}
	}
	if cur != nil && cur.files > 0 {
		harvest()
	}

	if len(e.sets) == 0 {
		return nil
	}
	return e
}

type chunkCompiler struct {
	c     *yara.Compiler
	files int
}

func newCompiler() (*chunkCompiler, error) {
	c, err := yara.NewCompiler()
	if err != nil {
		return nil, err
	}
	c.DisableIncludes()
	return &chunkCompiler{c: c}, nil
}

func finishCompiler(cc *chunkCompiler) *yaraSet {
	if cc == nil || cc.files == 0 {
		return nil
	}
	rules, err := cc.c.GetRules()
	if err != nil {
		return nil
	}
	s, err := yara.NewScanner(rules)
	if err != nil {
		return nil
	}
	s.SetTimeout(30 * time.Second)
	return &yaraSet{scanner: s, files: cc.files}
}

type yaraMatch struct {
	Rule      string
	Namespace string
	Tags      []string
}

func (e *yaraEngine) count() int { return e.ruleN }

// scanFile runs every compiled set against one file on disk.
func (e *yaraEngine) scanFile(path string) []yaraMatch {
	var out []yaraMatch
	var m yara.MatchRules
	for i := range e.sets {
		m = m[:0]
		if err := e.sets[i].scanner.SetCallback(&m); err != nil {
			continue
		}
		if err := e.sets[i].scanner.ScanFile(path); err != nil {
			continue
		}
		for _, r := range m {
			out = append(out, yaraMatch{Rule: r.Rule, Namespace: r.Namespace, Tags: r.Tags})
		}
	}
	return out
}
