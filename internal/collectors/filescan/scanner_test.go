package filescan

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

// makePE builds a minimal-but-valid PE for parser tests.
func makePE(t *testing.T, sections []peSectionSpec, tail []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "t.exe")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	buf := make([]byte, 0x80)
	copy(buf, "MZ")
	binary.LittleEndian.PutUint32(buf[0x3C:], 0x80)
	f.Write(buf)

	sec := make([]byte, 248) // PE sig + COFF(20) + optional(240-20+... simplified to 224)
	copy(sec, "PE\x00\x00")
	binary.LittleEndian.PutUint16(sec[4+2:], uint16(len(sections)))
	binary.LittleEndian.PutUint16(sec[4+16:], 240) // SizeOfOptionalHeader
	f.Write(sec[:24])                              // sig + COFF
	f.Write(make([]byte, 240))                     // optional header placeholder

	dataOffset := uint32(0x80 + 24 + 240 + len(sections)*40)
	for _, s := range sections {
		e := make([]byte, 40)
		copy(e, s.name)
		binary.LittleEndian.PutUint32(e[8:], uint32(len(s.data)))  // VirtualSize
		binary.LittleEndian.PutUint32(e[16:], uint32(len(s.data))) // SizeOfRawData
		binary.LittleEndian.PutUint32(e[20:], dataOffset)          // PointerToRawData
		binary.LittleEndian.PutUint32(e[36:], s.chars)
		dataOffset += uint32(len(s.data))
		f.Write(e)
	}
	for _, s := range sections {
		f.Write(s.data)
	}
	f.Write(tail)
	return p
}

type peSectionSpec struct {
	name  string
	data  []byte
	chars uint32
}

func TestAnalyzePENonPE(t *testing.T) {
	p := filepath.Join(t.TempDir(), "plain.txt")
	os.WriteFile(p, []byte("hello world this is not a PE"), 0o644)
	if analyzePE(p) != nil {
		t.Fatal("non-PE content must yield nil analysis")
	}
}

func TestAnalyzePEInstallerNDATA(t *testing.T) {
	rnd := make([]byte, 4096)
	for i := range rnd {
		rnd[i] = byte(i * 31 % 251) // deterministic pseudo-random
	}
	p := makePE(t, []peSectionSpec{
		{".text", make([]byte, 64), 0x60000020},
		{"ndata", rnd, 0x40000040},
	}, nil)
	res := analyzePE(p)
	if res == nil || !res.isInstaller {
		t.Fatalf("expected installer detection via ndata; got %+v", res)
	}
}

func TestAnalyzePEHighEntropyRWX(t *testing.T) {
	high := make([]byte, 4096)
	for i := range high {
		high[i] = byte(i * 7 % 251)
	}
	p := makePE(t, []peSectionSpec{
		{".textbss", make([]byte, 32), 0xE00000E0}, // RWX but excluded name
		{".evil", high, 0xE0000020},                // RWX + entropy candidate
	}, nil)
	res := analyzePE(p)
	if res == nil {
		t.Fatal("expected analysis result")
	}
	foundEvil := false
	for _, n := range res.rwxSections {
		if n == ".evil" {
			foundEvil = true
		}
		if n == ".textbss" {
			t.Error(".textbss must be excluded from RWX findings")
		}
	}
	if !foundEvil {
		t.Errorf("'.evil' section is RWX — expected in rwxSections, got %v", res.rwxSections)
	}
}

func TestSignatureEngineMatchAny(t *testing.T) {
	dir := t.TempDir()
	db := `{"version":"1","signatures":[{"id":"T1","name":"Test Sig","severity":"HIGH",
		"strings":["sekurlsa::logonpasswords"],"match_any":true,"file_types":[".ps1",".exe"]}]}`
	os.WriteFile(filepath.Join(dir, "malware_signatures.json"), []byte(db), 0o644)

	eng := loadSignatures(dir)
	if eng.count() != 1 {
		t.Fatalf("want 1 signature, got %d", eng.count())
	}

	content := []byte(`echo hello; sekurlsa::logonpasswords; exit`)
	matches := eng.scanContent(".ps1", content)
	if len(matches) != 1 || matches[0].sig.ID != "T1" {
		t.Fatalf("expected T1 match, got %+v", matches)
	}

	// wrong extension -> no match
	if m := eng.scanContent(".txt", content); len(m) != 0 {
		t.Fatalf("extension filter failed: %+v", m)
	}
}

func TestShannonEntropy(t *testing.T) {
	zeros := make([]byte, 1024)
	if e := shannonEntropy(zeros); e > 0.1 {
		t.Errorf("constant bytes should have ~0 entropy, got %.3f", e)
	}
	mixed := make([]byte, 256)
	for i := range mixed {
		mixed[i] = byte(i)
	}
	if e := shannonEntropy(mixed); e < 7.9 {
		t.Errorf("uniform-random-ish bytes should have ~8 entropy, got %.3f", e)
	}
}

func TestHasNativeExecutableMagic(t *testing.T) {
	tests := []struct {
		name  string
		magic []byte
		want  bool
	}{
		{name: "ELF", magic: []byte{0x7f, 'E', 'L', 'F'}, want: true},
		{name: "MachO64", magic: []byte{0xcf, 0xfa, 0xed, 0xfe}, want: true},
		{name: "fat MachO", magic: []byte{0xca, 0xfe, 0xba, 0xbe}, want: true},
		{name: "plain", magic: []byte("text"), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "extensionless")
			if err := os.WriteFile(path, tt.magic, 0o755); err != nil {
				t.Fatal(err)
			}
			if got := hasNativeExecutableMagic(path); got != tt.want {
				t.Fatalf("hasNativeExecutableMagic() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestDuplicateHashAggregatesPaths(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.bin")
	second := filepath.Join(dir, "second.bin")
	content := []byte("known malicious fixture")
	for _, path := range []string{first, second} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := hashFile(first)
	if err != nil {
		t.Fatal(err)
	}
	hash := fmt.Sprintf("%x", sum)
	st := &scanState{
		badHashes:    map[string]bool{hash: true},
		engine:       &signatureEngine{},
		seenHashes:   map[string]bool{},
		hashPaths:    map[string][]string{},
		hashFindings: map[string][]int{},
		seenTitles:   map[string]bool{},
	}
	st.scanFile(first, ".bin")
	st.scanFile(second, ".bin")
	if len(st.findings) != 1 {
		t.Fatalf("got %d findings, want one deduplicated finding", len(st.findings))
	}
	if st.findings[0].EvidenceClass != core.EvidenceConfirmedIndicator {
		t.Fatalf("evidence class=%s want %s", st.findings[0].EvidenceClass, core.EvidenceConfirmedIndicator)
	}
	paths, ok := st.findings[0].Details["paths"].([]string)
	if !ok || len(paths) != 2 || paths[0] != first || paths[1] != second {
		t.Fatalf("aggregated paths = %#v", st.findings[0].Details["paths"])
	}
}
