package wintrust

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Live Windows tests: system binaries are catalog-signed, freshly
// created files are unsigned. Skipped on non-Windows.
func TestSystemBinariesTrusted(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	cases := []string{
		`C:\Windows\System32\svchost.exe`,
		`C:\Windows\System32\notepad.exe`,
		`C:\Windows\explorer.exe`,
	}
	for _, p := range cases {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		res := CheckFileSignature(p)
		if !res.Signed || !res.Trusted {
			t.Errorf("%s should be signed+trusted (catalog), got %+v", p, res)
		} else {
			t.Logf("[ok] %s -> %+v", p, res)
		}
	}
}

func TestUnsignedTempFile(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	p := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(p, []byte("not a real binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := CheckFileSignature(p)
	if res.Signed || res.Trusted {
		t.Errorf("unsigned temp file must not verify, got %+v", res)
	}
}

func TestCatalogSignedWindowsFiles(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows catalog verification")
	}
	for _, path := range []string{`C:\Windows\System32\kernel32.dll`} {
		f, err := os.Open(path)
		if err != nil {
			t.Logf("cannot open catalog fixture %s: %v", path, err)
			continue
		}
		trusted := verifyCatalog(path, syscall.Handle(f.Fd()))
		f.Close()
		if !trusted {
			t.Errorf("catalog-signed Windows file was not verified: %s", path)
		}
	}
}

func TestDefenderSignedWindowsFiles(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows signature verification")
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		t.Skip("ProgramData is unavailable")
	}
	paths, err := filepath.Glob(filepath.Join(programData,
		"Microsoft", "Windows Defender", "Platform", "*", "MpRtp.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Skip("Defender fixture unavailable")
	}
	for _, path := range paths {
		res := CheckFileSignature(path)
		if !res.Signed || !res.Trusted {
			t.Errorf("signed Defender file was not verified: %s: %+v", path, res)
		}
	}
}

func TestCacheConsistency(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	p := `C:\Windows\System32\notepad.exe`
	if _, err := os.Stat(p); err != nil {
		t.Skip("no notepad")
	}
	a := CheckFileSignature(p)
	b := CheckFileSignature(p) // second call hits cache
	if a != b {
		t.Errorf("cache inconsistency: %+v vs %+v", a, b)
	}
}

// Embedded-signed binaries must yield a signer CN through the
// CryptQueryObject path. Catalog-only binaries legitimately return ""
// (no embedded message) — the first block documents that; the test
// requires at least ONE embedded candidate to produce a CN.
func TestSignerCNEmbeddedBinaries(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	// Catalog-signed on modern Windows: no embedded message -> ""
	catalogOnly := []string{
		`C:\Windows\System32\cmd.exe`,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	}
	for _, p := range catalogOnly {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if cn := SignerCommonName(p); cn != "" {
			t.Errorf("catalog-only %s should have empty CN, got %q", p, cn)
		}
	}

	// Third-party apps carry embedded Authenticode signatures.
	embedded := []string{
		`C:\Program Files\Mozilla Firefox\firefox.exe`,
		`C:\Program Files\nodejs\node.exe`,
	}
	found := false
	for _, p := range embedded {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		cn := SignerCommonName(p)
		t.Logf("[ok] %s -> %q", p, cn)
		if cn != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("no signer CN extracted from any embedded-signed candidate")
	}
}

func TestSignerCNUnsigned(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	p := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(p, []byte("not a real binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if cn := SignerCommonName(p); cn != "" {
		t.Errorf("unsigned file must have empty CN, got %q", cn)
	}
}

// SignerThumbprint contract: catalog-only and unsigned files yield ""
// (embedded-only by design). Real thumbprints from embedded-signed
// binaries are verified manually per the review-fix plan.
func TestSignerThumbprintBasics(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	catalogOnly := `C:\Windows\System32\cmd.exe`
	if _, err := os.Stat(catalogOnly); err == nil {
		if tp := SignerThumbprint(catalogOnly); tp != "" {
			t.Errorf("catalog-only %s should have empty thumbprint, got %q", catalogOnly, tp)
		}
	}
	p := filepath.Join(t.TempDir(), "fake.exe")
	if err := os.WriteFile(p, []byte("not a real binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	if tp := SignerThumbprint(p); tp != "" {
		t.Errorf("unsigned file must have empty thumbprint, got %q", tp)
	}
}

func TestNetworkPathsAreNotOpened(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only")
	}
	for _, p := range []string{
		`\\corvus-test-host.invalid\share\agent.exe`,
		`\\?\UNC\corvus-test-host.invalid\share\agent.exe`,
		`\\corvus-test-host.invalid@SSL\DavWWWRoot\agent.exe`,
	} {
		res := CheckFileSignature(p)
		if res.NotAccessed == "" || res.Signed || res.Trusted || res.Revoked {
			t.Errorf("%s must be refused without a signature verdict, got %+v", p, res)
		}
		if cn := SignerCommonName(p); cn != "" {
			t.Errorf("%s signer CN must be empty, got %q", p, cn)
		}
		if tp := SignerThumbprint(p); tp != "" {
			t.Errorf("%s thumbprint must be empty, got %q", p, tp)
		}
	}
	if res := CheckFileSignature(`C:\Windows\System32\svchost.exe`); res.NotAccessed != "" {
		t.Errorf("local system binary must still be verified, got %+v", res)
	}
}
