// Package filescan implements the file collector: hash IOC matching,
// string signatures and PE heuristic analysis.
//
// YARA lands in a later phase (cgo); the three stdlib detection layers
// already mirror legacy file_scanner.py behaviour including Sprint 7
// installer-awareness and dedup rules.
package filescan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "file_scanner"

const (
	maxHashSize    = 50 * 1024 * 1024 // 50 MB
	maxSigScanSize = 10 * 1024 * 1024 // 10 MB
	maxDepth       = 6
)

var targetExtensions = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".cpl": true, ".msi": true,
	".ps1": true, ".bat": true, ".cmd": true, ".vbs": true, ".js": true,
	".hta": true, ".wsf": true, ".com": true, ".sys": true, ".ocx": true,
	".so": true, ".dylib": true, ".sh": true, ".py": true, ".jar": true,
}

// skipDirNames are never descended into (huge, irrelevant, or noisy).
var skipDirNames = map[string]bool{
	"winsxs": true, "servicing": true, "installer": true, "assembly": true,
	"microsoft.net": true, "softwaredistribution": true, "node_modules": true,
	".git": true, ".svn": true, "recycle": true, "$recycle.bin": true,
	"proc": true, "sys": true, "dev": true, "run": true,
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }

func (s *Scanner) Heavy() bool { return true } // skipped by --quick

func (st *scanState) addFinding(f core.Finding) {
	st.mu.Lock()
	if hash, _ := f.Details["sha256"].(string); hash != "" {
		if paths := st.hashPaths[hash]; len(paths) > 0 {
			f.Details["paths"] = append([]string{}, paths...)
		}
		st.hashFindings[hash] = append(st.hashFindings[hash], len(st.findings))
	}
	st.findings = append(st.findings, f)
	st.mu.Unlock()
}

func (st *scanState) tryClaimTitle(title string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.seenTitles[title] {
		return false
	}
	st.seenTitles[title] = true
	return true
}

// defaultScanDirs returns high-risk directories per platform
// (legacy "Phase 1"; full-disk mode arrives with a --full flag later).
func defaultScanDirs(deep bool) []string {
	if deep {
		if runtime.GOOS == "windows" {
			var drives []string
			for letter := 'C'; letter <= 'Z'; letter++ {
				root := fmt.Sprintf("%c:\\", letter)
				if st, err := os.Stat(root); err == nil && st.IsDir() {
					drives = append(drives, root)
				}
			}
			return drives
		}
		return []string{"/"}
	}
	var dirs []string
	if home, err := os.UserHomeDir(); err == nil {
		for _, sub := range []string{"Downloads", "Desktop", "Documents"} {
			dirs = append(dirs, filepath.Join(home, sub))
		}
		switch runtime.GOOS {
		case "windows":
			appdata := os.Getenv("APPDATA")
			local := os.Getenv("LOCALAPPDATA")
			if local != "" {
				dirs = append(dirs, filepath.Join(local, "Temp"))
			}
			if appdata != "" {
				dirs = append(dirs, appdata)
			}
		default:
			dirs = append(dirs, "/tmp")
		}
	}
	if runtime.GOOS == "windows" {
		dirs = append(dirs, `C:\ProgramData`)
	} else {
		dirs = append(dirs, "/opt")
	}
	return dirs
}

type scanState struct {
	mu           sync.Mutex
	findings     []core.Finding
	badHashes    map[string]bool
	engine       *signatureEngine
	yara         *yaraEngine
	seenHashes   map[string]bool // sha256 -> collapsed
	hashPaths    map[string][]string
	hashFindings map[string][]int
	seenTitles   map[string]bool // PE heuristic title dedup
	filesScanned int
}

// selfPath is the running executable; never scanned.
var selfPath string

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	// Self-scan guard: our own binary embeds the very detection strings
	// we search for — it would flag itself (classic AV self-detection).
	if self, err := os.Executable(); err == nil {
		if abs, err := filepath.Abs(self); err == nil {
			selfPath = abs
		}
	}

	var yara *yaraEngine
	if cfg.SigpackDir != "" {
		yara = newYaraEngine(filepath.Join(cfg.SigpackDir, "tp", "yara"), cfg.EnableCommunityYARA)
		// The curated local list is the only revocation source; no CRL or
		// OCSP request is made during an offline scan.
		wintrust.SetRevokedListPath(filepath.Join(cfg.SigpackDir, "tp", "revoked_certs.txt"))
	} else {
		wintrust.SetRevokedListPath("")
	}
	st := &scanState{
		badHashes:    collectorutil.LoadIOCFile(cfg.SigpackDir, filepath.Join("tp", "bad_hashes.txt")),
		engine:       loadSignatures(cfg.SigpackDir),
		yara:         yara,
		seenHashes:   map[string]bool{},
		hashPaths:    map[string][]string{},
		hashFindings: map[string][]int{},
		seenTitles:   map[string]bool{},
	}
	if len(st.badHashes) > 0 {
		fmt.Printf("  [i] %d bad hashes loaded\n", len(st.badHashes))
	}
	fmt.Printf("  [i] %d string signatures loaded\n", st.engine.count())
	if st.yara != nil {
		fmt.Printf("  [i] YARA engine loaded: %d rule file(s)\n", st.yara.count())
	} else {
		fmt.Println("  [i] YARA not available (build without -tags yara or no rules dir)")
	}

	// Phase A: collect candidate paths (sequential walk).
	var paths []string
	depthLimit := maxDepth
	if cfg.DeepScan {
		// Deep scans intentionally traverse the complete selected filesystem.
		// The directory exclusion list still protects pseudo filesystems and
		// other paths that cannot contain useful executable evidence.
		depthLimit = int(^uint(0) >> 1)
	}
	for _, dir := range defaultScanDirs(cfg.DeepScan) {
		if ctx.Err() != nil {
			return st.findings, ctx.Err()
		}
		st.collect(ctx, dir, 0, depthLimit, &paths)
	}
	fmt.Printf("  [i] %d target files queued\n", len(paths))

	// Phase B: parallel analysis — workers adapt to CPU count and always
	// leave one core free (legacy lightweight-mode philosophy).
	workers := min(4, max(1, runtime.NumCPU()-1))
	jobs := make(chan string)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				st.scanFile(p, strings.ToLower(filepath.Ext(p)))
			}
		}()
	}
	for i, p := range paths {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return st.findings, ctx.Err()
		case jobs <- p:
		}
		if i%1000 == 0 && i > 0 {
			fmt.Printf("  [i] %d/%d files analysed...\n", i, len(paths))
		}
	}
	close(jobs)
	wg.Wait()

	fmt.Printf("  [i] %d files scanned, %d finding(s)\n", st.filesScanned, len(st.findings))
	return st.findings, nil
}

// installerPolicy decides the Layer-3 signature-aware shortcut for a PE
// with heuristic hits. It returns (confidence, true) when ONE consolidated
// INFO finding should be emitted before returning, and (0, false) when
// scanning must continue to the detailed heuristic findings.
//
// Review-fix gating: only a trusted AND not-revoked signature takes a
// trusted path. A revoked-certificate binary falls through to untrusted
// handling — stolen-cert abuse must never look benign. A trusted signed
// installer emits a conf-15 audit-parity note instead of being silently
// suppressed.
func installerPolicy(trusted, revoked, isInstaller, heuristics bool) (int, bool) {
	if !heuristics {
		return 0, false
	}
	if trusted && !revoked {
		if isInstaller {
			return 15, true // signed installer audit-parity note
		}
		return 20, true // trusted heuristic trace
	}
	if isInstaller {
		return 30, true // untrusted (or revoked-signed) installer payload
	}
	return 0, false
}

func (st *scanState) collect(ctx context.Context, dir string, depth, depthLimit int, out *[]string) {
	if depth > depthLimit {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return
		default:
		}
		p := filepath.Join(dir, e.Name())
		if e.IsDir() {
			name := strings.ToLower(e.Name())
			if skipDirNames[name] || strings.HasPrefix(name, "go-build") {
				continue // go-build = ephemeral Go test/build caches
			}
			st.collect(ctx, p, depth+1, depthLimit, out)
			continue
		}
		if !targetExtensions[strings.ToLower(filepath.Ext(e.Name()))] && !hasNativeExecutableMagic(p) {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxHashSize {
			continue
		}
		*out = append(*out, p)
	}
}

func hasNativeExecutableMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return false
	}
	if magic[0] == 0x7f && string(magic[1:]) == "ELF" {
		return true
	}
	switch magic {
	case [4]byte{0xfe, 0xed, 0xfa, 0xce}, [4]byte{0xce, 0xfa, 0xed, 0xfe},
		[4]byte{0xfe, 0xed, 0xfa, 0xcf}, [4]byte{0xcf, 0xfa, 0xed, 0xfe},
		[4]byte{0xca, 0xfe, 0xba, 0xbe}:
		return true
	}
	return false
}

func (st *scanState) scanFile(path, ext string) {
	if selfPath != "" {
		if p, err := filepath.Abs(path); err == nil && strings.EqualFold(p, selfPath) {
			return // never scan ourselves
		}
	}
	st.mu.Lock()
	st.filesScanned++
	seenHashes := st.seenHashes
	st.mu.Unlock()

	// ---- Layer 1: hash IOC (+ dedup anchor) ----
	var sumHex string
	sum, err := hashFile(path)
	if err == nil {
		sumHex = hex.EncodeToString(sum[:])
		st.mu.Lock()
		dup := seenHashes[sumHex]
		st.hashPaths[sumHex] = append(st.hashPaths[sumHex], path)
		if !dup {
			seenHashes[sumHex] = true
		} else {
			paths := append([]string{}, st.hashPaths[sumHex]...)
			for _, idx := range st.hashFindings[sumHex] {
				st.findings[idx].Details["paths"] = paths
			}
		}
		st.mu.Unlock()
		if dup {
			return // identical binary already processed
		}
		if st.badHashes[strings.ToLower(sumHex)] {
			f := core.NewFinding(moduleName, core.RiskCritical,
				"Malicious file detected: "+filepath.Base(path),
				"File hash matches known malware signature.")
			f.EvidenceClass = core.EvidenceConfirmedIndicator
			f.Confidence = 98
			f.Details = map[string]any{
				"path": path, "sha256": sumHex,
				"detection": "Hash Match",
			}
			f.MitreID = "T1204.002"
			f.Remediation = "Quarantine or delete the file; run a full AV scan."
			st.addFinding(f)
			return // definitive — no further analysis needed
		}
	}

	// ---- Layer 2: string signatures ----
	if info, err := os.Stat(path); err == nil && info.Size() <= maxSigScanSize {
		if data, err := os.ReadFile(path); err == nil {
			lower := []byte(strings.ToLower(string(data)))
			for _, m := range st.engine.scanContent(ext, lower) {
				f := core.NewFinding(moduleName,
					severityToRisk(m.sig.Severity),
					fmt.Sprintf("Malware signature: %s — %s", m.sig.Name, filepath.Base(path)),
					fmt.Sprintf("File contains strings matching %s (%s).", m.sig.Name, m.sig.ID))
				f.Confidence = 90
				f.Details = map[string]any{
					"path": path, "signature_id": m.sig.ID,
					"matched_strings": strings.Join(m.matched, ", "),
					"detection":       "Signature Match",
				}
				f.MitreID = "T1204.002"
				f.Remediation = "Delete or quarantine the file."
				applySignedVendorDowngrade(&f, path)
				st.addFinding(f)
			}
		}
	}

	// ---- Layer 2b: YARA rules (when built with -tags yara) ----
	if st.yara != nil {
		if info, err := os.Stat(path); err == nil && info.Size() <= 32*1024*1024 {
			for _, m := range st.yara.scanFile(path) {
				f := core.NewFinding(moduleName, core.RiskHigh,
					fmt.Sprintf("YARA rule match: %s — %s", m.Rule, filepath.Base(path)),
					fmt.Sprintf("File matched YARA rule '%s' (namespace %s).",
						m.Rule, m.Namespace))
				f.Confidence = 88
				f.Details = map[string]any{
					"path": path, "yara_rule": m.Rule,
					"tags": strings.Join(m.Tags, ","), "detection": "YARA",
				}
				f.MitreID = "T1204.002"
				f.Remediation = "Quarantine the file; investigate rule context."
				applySignedVendorDowngrade(&f, path)
				st.addFinding(f)
			}
		}
	}

	// ---- Layer 3: PE heuristics (executables only) ----
	switch ext {
	case ".exe", ".dll", ".scr", ".cpl":
	default:
		return
	}
	pe := analyzePE(path)
	if pe == nil {
		return
	}
	base := filepath.Base(path)

	hasHeuristics := len(pe.packerSections) > 0 ||
		len(pe.highEntropy) > 0 || len(pe.rwxSections) > 0

	// ---- Signature-aware risk policy (Sprint 7 port, Faz 3) ----
	sig := wintrust.CheckFileSignature(path)

	if conf, shortcut := installerPolicy(sig.Trusted, sig.Revoked, pe.isInstaller, hasHeuristics); shortcut {
		switch conf {
		case 15: // trusted signed installer — audit parity, never silent
			title := fmt.Sprintf("Signed installer package: %s", base)
			if st.tryClaimTitle(title + "|" + sumHex) {
				f := core.NewFinding(moduleName, core.RiskInfo, title,
					"Binary verified against a machine-trusted root AND built by a "+
						"known installer framework — compressed payload is expected. "+
						"Recorded for audit parity; suppressed findings would hide stolen-cert abuse.")
				f.Confidence = 15
				f.Details = map[string]any{
					"path": path, "sha256": sumHex,
					"fp_reason":       "trusted-signed installer payload",
					"packer_sections": pe.packerSections,
					"high_entropy":    pe.highEntropy,
					"rwx_sections":    pe.rwxSections,
				}
				f.MitreID = "T1027.002"
				f.Remediation = "No action needed unless vendor unknown."
				st.addFinding(f)
			}
		case 20: // trusted heuristic trace
			title := fmt.Sprintf("Signed heuristic match: %s", base)
			if st.tryClaimTitle(title + "|" + sumHex) {
				f := core.NewFinding(moduleName, core.RiskInfo, title,
					"Binary verified against a machine-trusted root but carries "+
						"packed/high-entropy/RWX sections. Expected for installers, "+
						"protectors and JIT-heavy software; noted for audit.")
				f.Confidence = 20
				f.Details = map[string]any{
					"path": path, "sha256": sumHex,
					"fp_reason":       "Trusted-root signature (embedded or catalog)",
					"packer_sections": pe.packerSections,
					"high_entropy":    pe.highEntropy,
					"rwx_sections":    pe.rwxSections,
				}
				f.MitreID = "T1027.002"
				f.Remediation = "No action needed unless the vendor is unknown to your org."
				st.addFinding(f)
			}
		case 30: // untrusted (or revoked-signed) installer payload
			title := fmt.Sprintf("Installer package: %s", base)
			if st.tryClaimTitle(title + "|" + sumHex) {
				desc := "Binary built by a known installer framework with compressed/high-entropy " +
					"sections — normal for installers, not a packing indicator."
				details := map[string]any{
					"path":      path,
					"sha256":    sumHex,
					"fp_reason": "Installer framework payload",
				}
				if sig.Revoked {
					details["revoked_signer"] = true
					desc += " Signer certificate is on the local revocation list — treat provenance as unverified."
				}
				f := core.NewFinding(moduleName, core.RiskInfo, title, desc)
				f.Confidence = 30
				f.Details = details
				f.MitreID = "T1027.002"
				f.Remediation = "No action needed if installer source is trusted."
				st.addFinding(f)
			}
		}
		return
	}

	// Packer TOOL itself (upx.exe etc.) — packed by its own nature.
	if len(pe.packerSections) > 0 && isPackerToolItself(path, base) {
		title := fmt.Sprintf("Packer tool detected: %s", base)
		if st.tryClaimTitle(title + "|" + sumHex) {
			f := core.NewFinding(moduleName, core.RiskInfo, title,
				"This is a packing utility, not packed malware.")
			f.Confidence = 85
			f.Details = map[string]any{
				"path": path, "sha256": sumHex,
				"fp_reason":       "Binary is a packer tool itself",
				"packer_sections": pe.packerSections,
			}
			f.MitreID = "T1027.002"
			f.Remediation = "No action needed — packing utility."
			st.addFinding(f)
		}
		return
	}

	emit := func(kind, title, desc string, risk core.RiskLevel, conf int, extra map[string]any) {
		if !st.tryClaimTitle(title + "|" + sumHex) {
			return
		}
		f := core.NewFinding(moduleName, risk, title, desc)
		f.Kind = kind
		f.Confidence = conf
		d := map[string]any{"path": path, "sha256": sumHex}
		for k, v := range extra {
			d[k] = v
		}
		f.Details = d
		f.MitreID = "T1027.002"
		f.Remediation = "Investigate origin; submit to sandbox if unexpected."
		st.addFinding(f)
	}

	if len(pe.packerSections) > 0 {
		emit("file.packed", fmt.Sprintf("Packed executable detected: %s", base),
			fmt.Sprintf("PE contains known packer section(s): %s.", strings.Join(pe.packerSections, ", ")),
			core.RiskHigh, 55,
			map[string]any{"packer_sections": pe.packerSections})
	}
	if len(pe.highEntropy) > 0 {
		emit("file.high_entropy", fmt.Sprintf("High-entropy PE sections: %s", base),
			"PE sections with entropy >7.0 (packed/encrypted).",
			core.RiskMedium, 40,
			map[string]any{"high_entropy_sections": pe.highEntropy})
	}
	if len(pe.rwxSections) > 0 {
		emit("file.rwx_section", fmt.Sprintf("RWX PE sections: %s", base),
			"PE has writable+executable sections — possible self-modifying code.",
			core.RiskMedium, 45,
			map[string]any{"rwx_sections": pe.rwxSections})
	}
}

// packerToolNames: binaries that ARE packers (packed by themselves).
var packerToolNames = map[string]bool{
	"upx.exe": true, "upx": true, "mpress.exe": true, "petite.exe": true,
}

func isPackerToolItself(path, basename string) bool {
	lower := strings.ToLower(basename)
	if !packerToolNames[lower] {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false // name matches but unreadable — don't exempt
	}
	defer f.Close()
	header := make([]byte, 8192)
	n, _ := f.Read(header)
	if n <= 0 {
		return false
	}
	h := string(header[:n])
	return strings.Contains(h, "Ultimate Packer for eXecutables") ||
		strings.Contains(h, "UPX")
}

func hashFile(path string) ([32]byte, error) {
	var out [32]byte
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return out, err
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}
