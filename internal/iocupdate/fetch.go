package iocupdate

// HTTP fetch helpers and community-YARA metadata.

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// maxFeedBytes caps any single feed response body (256 MB) so a
// runaway mirror cannot OOM the updater.
const maxFeedBytes = 256 << 20

func httpFetch(timeout time.Duration) fetchFunc {
	return fetchWithCap(timeout, maxFeedBytes)
}

// fetchWithCap is httpFetch with an explicit response-size limit so
// the cap is testable without downloading hundreds of MB.
func fetchWithCap(timeout time.Duration, capBytes int64) fetchFunc {
	client := &http.Client{Timeout: timeout}
	return func(url string) ([]byte, error) {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > capBytes {
			return nil, fmt.Errorf("feed response exceeds %d MB cap: %s", capBytes>>20, url)
		}
		return data, nil
	}
}

type yaraSummary struct {
	FeedsProcessed  int `json:"feeds_processed"`
	RulesDownloaded int `json:"rules_downloaded"`
}

// writeYaraMetadata drops a small _metadata.json next to each community
// rule pack so field operators can see provenance + freshness.
func writeYaraMetadata(yaraRoot string, feed yaraFeed, count, prev int) {
	meta := fmt.Sprintf(`{
  "source": %q,
  "url": %q,
  "last_updated": %q,
  "rules_count": %d,
  "previous_count": %d
}
`, feed.Name, feed.URL, time.Now().UTC().Format(time.RFC3339), count, prev)

	p := filepath.Join(yaraRoot, filepath.FromSlash(feed.TargetSubdir), "_metadata.json")
	if err := os.WriteFile(p, []byte(meta), 0o644); err != nil {
		fmt.Printf("  [!] metadata write failed for %s: %v\n", feed.Name, err)
	}
}
