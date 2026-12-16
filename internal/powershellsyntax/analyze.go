// Package powershellsyntax recognizes a narrow, observable PowerShell syntax
// combination. It does not infer that the code ran successfully or is malicious.
package powershellsyntax

import (
	"regexp"
	"strings"
)

var longEncodedText = regexp.MustCompile(`[A-Za-z0-9+/=]{80,}`)
var scriptBlockCreate = regexp.MustCompile(`(?i)\[\s*scriptblock\s*\]\s*::\s*create\b`)

// LayeredLoaderSignals returns the four syntax components only when they all
// occur in the same script block or file. Long encoded runs are discarded
// before matching so accidental words inside opaque data cannot satisfy it.
func LayeredLoaderSignals(source string) []string {
	text := ReviewText(source)
	if !strings.Contains(text, "frombase64string") ||
		!(strings.Contains(text, "createdecryptor") || strings.Contains(text, "invoke-aesdecrypt")) ||
		!(strings.Contains(text, "gzipstream") || strings.Contains(text, "deflatestream")) ||
		!scriptBlockCreate.MatchString(text) {
		return nil
	}
	return []string{"base64_decode", "decryption", "decompression", "dynamic_scriptblock_creation"}
}

// ReviewText masks opaque encoded runs before simple syntax checks. It is
// never used as report evidence because the remaining text may contain secrets.
func ReviewText(source string) string {
	return strings.ToLower(longEncodedText.ReplaceAllString(source, " "))
}
