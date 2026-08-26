package wintrust

// Local revoked-certificate list — the ONLY revocation source.
//
// Offline-first invariant: no CRL fetch, no OCSP, no AIA chasing, ever.
// WinVerifyTrust runs with WTD_CACHE_ONLY_URL_RETRIEVAL; revocation of a
// trusted signer is decided exclusively against a curated local list of
// SHA-1 certificate thumbprints (sigpack/tp/revoked_certs.txt). There is
// no public auto-feed for "certs abused by malware" — the list is manual
// threat intel, so it ships empty and stays curated by the operator.
//
// Catalog-signed files are out of scope v1: stolen-cert abuse targets
// embedded Authenticode signatures, which is what SignerThumbprint reads.

import (
	"bufio"
	"bytes"
	"os"
	"strings"
	"sync"
)

var (
	revokedMu     sync.Mutex
	revokedPath   string
	revokedLoaded bool
	revokedSet    map[string]bool
)

// SetRevokedListPath points the checker at the curated thumbprint list
// and forces a reload on the next query. Call before the first scan;
// safe to call again to swap lists in-process.
//
// Swapping the list does NOT invalidate CheckFileSignature's per-path
// result cache: verdicts already computed keep their old revocation
// status. Call SetRevokedListPath before the first scan.
func SetRevokedListPath(p string) {
	revokedMu.Lock()
	defer revokedMu.Unlock()
	revokedPath = p
	revokedLoaded = false
	revokedSet = nil
}

// isRevokedThumbprint reports whether the lowercase-hex thumbprint is
// on the curated list. Empty input is never revoked. The list loads
// lazily on first query; an unreadable/missing file behaves as empty.
func isRevokedThumbprint(h string) bool {
	if h == "" {
		return false
	}
	revokedMu.Lock()
	defer revokedMu.Unlock()
	if !revokedLoaded {
		if revokedPath != "" {
			if data, err := os.ReadFile(revokedPath); err == nil {
				revokedSet = parseRevokedList(data)
			}
		}
		if revokedSet == nil {
			revokedSet = map[string]bool{}
		}
		revokedLoaded = true
	}
	return revokedSet[strings.ToLower(h)]
}

// parseRevokedList parses one SHA-1 thumbprint per line: 40 hex chars,
// uppercase tolerated (normalized), '#' comments and blank lines
// ignored, malformed lines skipped silently.
func parseRevokedList(data []byte) map[string]bool {
	out := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm := strings.ToLower(line)
		if !isSHA1Thumbprint(norm) {
			continue
		}
		out[norm] = true
	}
	return out
}

// isSHA1Thumbprint accepts exactly 40 lowercase hex characters.
func isSHA1Thumbprint(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		default:
			return false
		}
	}
	return true
}
