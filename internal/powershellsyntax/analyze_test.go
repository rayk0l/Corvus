package powershellsyntax

import (
	"strings"
	"testing"
)

func TestLayeredLoaderSignals(t *testing.T) {
	loader := `$bytes=[Convert]::FromBase64String($text); $plain=Invoke-AesDecrypt $bytes; $stream=[IO.Compression.GZipStream]::new($plain); $sb=[ScriptBlock]::Create($code); & $sb`
	if got := LayeredLoaderSignals(loader); len(got) != 4 {
		t.Fatalf("layered syntax signals=%v", got)
	}
	for _, benign := range []string{
		`$bytes=[Convert]::FromBase64String($text); $plain=Invoke-AesDecrypt $bytes; $stream=[IO.Compression.GZipStream]::new($plain)`,
		`$sb=[ScriptBlock]::Create('Get-Date'); & $sb`,
		`# ` + strings.Repeat("A", 100) + `\n[ScriptBlock]::Create($code)`,
	} {
		if got := LayeredLoaderSignals(benign); len(got) != 0 {
			t.Fatalf("benign syntax escalated: %v", got)
		}
	}
}
