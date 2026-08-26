package filescan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

// String-signature engine — port of legacy SignatureEngine
// (iocs/malware_signatures.json format).

type signatureDef struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Severity  string   `json:"severity"`
	Strings   []string `json:"strings"`
	MatchAny  bool     `json:"match_any"`
	FileTypes []string `json:"file_types"`
}

type signaturesFile struct {
	Version    string         `json:"version"`
	Signatures []signatureDef `json:"signatures"`
}

type sigMatch struct {
	sig     signatureDef
	matched []string
}

type signatureEngine struct {
	sigs []signatureDef
}

// loadSignatures reads the signature database; missing file = empty
// engine (scan continues without that intel layer).
func loadSignatures(baseDir string) *signatureEngine {
	eng := &signatureEngine{}
	if baseDir == "" {
		return eng
	}
	for _, rel := range []string{
		filepath.Join("tp", "malware_signatures.json"),
		"malware_signatures.json",
	} {
		data, err := os.ReadFile(filepath.Join(baseDir, rel))
		if err != nil {
			continue
		}
		var sf signaturesFile
		if json.Unmarshal(data, &sf) == nil {
			eng.sigs = sf.Signatures
		}
		break
	}
	return eng
}

func (e *signatureEngine) count() int { return len(e.sigs) }

func severityToRisk(sev string) core.RiskLevel {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return core.RiskCritical
	case "HIGH":
		return core.RiskHigh
	default:
		return core.RiskMedium
	}
}

func extAllowed(s signatureDef, ext string) bool {
	if len(s.FileTypes) == 0 {
		return true
	}
	for _, t := range s.FileTypes {
		if strings.EqualFold(t, ext) {
			return true
		}
	}
	return false
}

// scanContent matches the (lowercased) file content against applicable
// signatures.
//
// Anti-FP matching policy (fixes a latent legacy bug): short tool-name
// tokens ("getST", "Rubeus", "ESC1") occur by chance inside megabytes of
// binary/compressed data, so a SINGLE short hit must never fire. Rules:
//   - match_any fires on >= 2 distinct string hits, OR
//   - one hit whose needle is >= 10 chars (long enough to be meaningful)
//   - non-match_any semantics unchanged (all strings required)
func (e *signatureEngine) scanContent(ext string, contentLower []byte) []sigMatch {
	var matches []sigMatch
	for _, s := range e.sigs {
		if !extAllowed(s, ext) {
			continue
		}
		hits := 0
		var matched []string
		longest := 0
		for _, needle := range s.Strings {
			if contains(contentLower, []byte(strings.ToLower(needle))) {
				hits++
				if len(needle) > longest {
					longest = len(needle)
				}
				if len(matched) < 5 {
					matched = append(matched, needle)
				}
			}
		}
		ok := false
		switch {
		case s.MatchAny:
			ok = hits >= 2 || (hits == 1 && longest >= 10)
		default:
			ok = hits == len(s.Strings) && len(s.Strings) > 0
		}
		if ok {
			matches = append(matches, sigMatch{sig: s, matched: matched})
		}
	}
	return matches
}
