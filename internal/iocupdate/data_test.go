package iocupdate

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// repoTPPath resolves a file in the repository's sigpack/tp directory
// relative to this package (internal/iocupdate).
func repoTPPath(name string) string {
	return filepath.Join("..", "..", "sigpack", "tp", name)
}

// TestRepoBadDomainsContainNoSharedPlatformHosts is a data test: it reads
// the bad_domains.txt that ships in the repository and fails if any entry
// is a shared platform host the updater would reject. Such an entry
// matches ordinary use of a mainstream service, so a shipped list that
// contains one produces findings on nearly every endpoint.
func TestRepoBadDomainsContainNoSharedPlatformHosts(t *testing.T) {
	path := repoTPPath("bad_domains.txt")
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s not present in this checkout", path)
	}
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()

	rejected := rejectedIOCEntries["bad_domains.txt"]
	var hits []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rejected[line] {
			hits = append(hits, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if len(hits) > 0 {
		sort.Strings(hits)
		t.Fatalf("%s contains %d shared platform host(s) that cannot serve as domain IOCs: %s",
			path, len(hits), strings.Join(hits, ", "))
	}
}
