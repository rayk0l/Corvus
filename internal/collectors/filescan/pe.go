package filescan

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"strings"
)

// Port of legacy-python/src/scanners/file_scanner.py PE analysis
// (Sprint 3.1 headers/entropy + Sprint 7 installer awareness).

const (
	maxEntropyRead   = 256 * 1024 // bytes sampled per section
	scPEHeaderLimit  = 1 << 20    // bogus e_lfanew guard (>1MB)
	scnMemExecute    = 0x20000000
	scnMemWrite      = 0x80000000
	entropyThreshold = 7.0
)

// packerSectionNames: section names unique to packers/protectors.
var packerSectionNames = map[string]bool{
	"upx0": true, "upx1": true, "upx2": true, "upx!": true,
	".aspack": true, ".adata": true, ".aspackd": true,
	".themida": true, ".winlice": true,
	".vmp0": true, ".vmp1": true, ".vmp2": true,
	".nsp0": true, ".nsp1": true, ".nsp2": true,
	"petite": true, ".wwpack": true, ".mz": true,
}

// resourceOnlySections naturally carry high entropy (compressed icons).
var resourceOnlySections = map[string]bool{
	".rsrc": true, ".qtmimed": true,
}

// installerMarkers: byte signatures of legit installer frameworks.
// Ported from Sprint 7 — installers legitimately ship compressed
// payloads; heuristic noise on them was ~90% of legacy File Scanner FPs.
var installerMarkers = [][]byte{
	[]byte("Nullsoft"), []byte("NullsoftInst"),
	[]byte("Inno Setup"), []byte("InnoSetupVersion"),
	[]byte("InstallShield"), []byte("Wise Installation"),
	[]byte("Squirrel"), []byte("7-Zip SFX"), []byte("WinRAR SFX"),
	[]byte("Advanced Installer"), []byte("BitRock"), []byte("install4j"),
}

type peSection struct {
	name            string
	rawSize, rawPtr uint32
	characteristics uint32
}

type peAnalysis struct {
	packerSections []string
	highEntropy    []string // "name (7.42)"
	rwxSections    []string
	isInstaller    bool
}

func hasMarker(head []byte) bool {
	for _, m := range installerMarkers {
		if contains(head, m) {
			return true
		}
	}
	return false
}

func contains(haystack, needle []byte) bool {
	return strings.Index(string(haystack), string(needle)) >= 0
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// analyzePE parses headers and runs the three checks plus installer
// detection. Returns nil analysis for non-PE/truncated/garbage input.
func analyzePE(path string) *peAnalysis {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	dos := make([]byte, 64)
	if readFull(f, dos) < 64 || dos[0] != 'M' || dos[1] != 'Z' {
		return nil
	}
	eLfanew := binary.LittleEndian.Uint32(dos[0x3C:])
	if eLfanew > scPEHeaderLimit {
		return nil
	}
	if _, err := f.Seek(int64(eLfanew), 0); err != nil {
		return nil
	}
	sig := make([]byte, 4)
	if readFull(f, sig) < 4 || sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0 {
		return nil
	}

	coff := make([]byte, 20)
	if readFull(f, coff) < 20 {
		return nil
	}
	numSections := binary.LittleEndian.Uint16(coff[2:])
	optSize := binary.LittleEndian.Uint16(coff[16:])
	if numSections == 0 || numSections > 96 {
		return nil
	}
	if _, err := f.Seek(int64(eLfanew)+4+20+int64(optSize), 0); err != nil {
		return nil
	}

	res := &peAnalysis{}
	head := make([]byte, 65536)
	sections := make([]peSection, 0, numSections)
	entryBuf := make([]byte, 40)

	for i := 0; i < int(numSections); i++ {
		if readFull(f, entryBuf) < 40 {
			break
		}
		name := strings.ToLower(strings.TrimRight(string(entryBuf[:8]), "\x00"))
		sec := peSection{
			name:            name,
			rawSize:         binary.LittleEndian.Uint32(entryBuf[16:]),
			rawPtr:          binary.LittleEndian.Uint32(entryBuf[20:]),
			characteristics: binary.LittleEndian.Uint32(entryBuf[36:]),
		}
		sections = append(sections, sec)

		if packerSectionNames[name] {
			res.packerSections = append(res.packerSections, name)
		}
		if sec.characteristics&scnMemExecute != 0 && sec.characteristics&scnMemWrite != 0 && name != ".textbss" {
			res.rwxSections = append(res.rwxSections, name)
		}
	}

	// Entropy pass runs AFTER the whole section table is consumed —
	// seeking into section data mid-loop would corrupt table reads.
	for _, sec := range sections {
		if sec.rawSize == 0 || sec.rawPtr == 0 {
			continue
		}
		if _, err := f.Seek(int64(sec.rawPtr), 0); err != nil {
			continue
		}
		buf := make([]byte, min64(int64(sec.rawSize), maxEntropyRead))
		if n := readFull(f, buf); n > 0 {
			if e := shannonEntropy(buf[:n]); e > entropyThreshold {
				res.highEntropy = append(res.highEntropy,
					fmt.Sprintf("%s (%.2f)", sec.name, e))
			}
		}
	}

	// Installer detection: ndata section OR framework marker in head.
	for _, s := range sections {
		if s.name == "ndata" {
			res.isInstaller = true
			break
		}
	}
	if !res.isInstaller {
		if _, err := f.Seek(0, 0); err == nil {
			if n := readFull(f, head); n >= 8 && hasMarker(head[:n]) {
				res.isInstaller = true
			}
		}
	}

	// Resource-only entropy is pure noise — drop when nothing else fired.
	if len(res.highEntropy) > 0 && len(res.packerSections) == 0 && len(res.rwxSections) == 0 {
		allRes := true
		for _, h := range res.highEntropy {
			if !resourceOnlySections[strings.Fields(h)[0]] {
				allRes = false
				break
			}
		}
		if allRes {
			res.highEntropy = nil
		}
	}
	if res.packerSections == nil && res.highEntropy == nil && res.rwxSections == nil && !res.isInstaller {
		return nil
	}
	return res
}

func readFull(f *os.File, buf []byte) int {
	total := 0
	for total < len(buf) {
		n, err := f.Read(buf[total:])
		total += n
		if err != nil {
			break
		}
	}
	return total
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
