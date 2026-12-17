// Package filescan implements the file collector: hash IOC matching,
// string signatures and PE heuristic analysis.
//
// YARA lands in a later phase (cgo); the three stdlib detection layers
// already mirror legacy file_scanner.py behaviour including Sprint 7
// installer-awareness and dedup rules.
package filescan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/powershellsyntax"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "file_scanner"
const corvusModulePath = "github.com/rayk0l/corvus/cmd/corvus"

const (
	maxHashSize    = 50 * 1024 * 1024 // 50 MB
	maxSigScanSize = 10 * 1024 * 1024 // 10 MB
	maxDepth       = 6
)

var errFileChanged = errors.New("file changed during bounded read")
var errFileOverLimit = errors.New("file exceeded read limit")

var targetExtensions = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".cpl": true, ".msi": true,
	".ps1": true, ".bat": true, ".cmd": true, ".vbs": true, ".js": true,
	".hta": true, ".wsf": true, ".com": true, ".sys": true, ".ocx": true,
	".so": true, ".dylib": true, ".sh": true, ".py": true, ".jar": true,
	// Server-side web scripts: without these the WEBSHELL_ASPX and
	// WEBSHELL_PHP string signatures could never be evaluated.
	".aspx": true, ".ashx": true, ".asp": true, ".php": true,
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

func (s *Scanner) Heavy() bool { return true }

func (st *scanState) addFinding(f core.Finding) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if hash, _ := f.Details["sha256"].(string); hash != "" {
		if paths := st.hashPaths[hash]; len(paths) > 0 {
			f.Details["paths"] = append([]string{}, paths...)
		}
		st.hashFindings[hash] = append(st.hashFindings[hash], len(st.findings))
	}
	st.findings = append(st.findings, f)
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

// defaultScanDirs returns either fixed Windows drive-letter roots for a full
// scan or platform-specific high-risk directories for direct collector runs.
func defaultScanDirs(fullDisk bool) []string {
	if fullDisk {
		if runtime.GOOS == "windows" {
			return LocalFixedRoots()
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

func scanDirs(cfg *core.Config) []string {
	if cfg != nil && cfg.FullDisk && len(cfg.FileRoots) > 0 {
		return append([]string{}, cfg.FileRoots...)
	}
	if cfg == nil || cfg.FullDisk || runtime.GOOS != "windows" || len(cfg.UserProfiles) == 0 {
		return defaultScanDirs(cfg != nil && cfg.FullDisk)
	}
	var dirs []string
	for _, profile := range cfg.UserProfiles {
		if !profile.Accessible || profile.Path == "" {
			continue
		}
		for _, sub := range []string{
			"Downloads", "Desktop", "Documents", `AppData\Local\Temp`, `AppData\Roaming`,
		} {
			dirs = append(dirs, filepath.Join(profile.Path, sub))
		}
	}
	dirs = append(dirs, `C:\ProgramData`)
	return dirs
}

type scanState struct {
	mu           sync.Mutex
	ctx          context.Context
	findings     []core.Finding
	badHashes    map[string]bool
	engine       *signatureEngine
	yara         *yaraEngine
	seenHashes   map[string]bool // sha256 -> collapsed
	hashPaths    map[string][]string
	hashFindings map[string][]int
	seenTitles   map[string]bool // PE heuristic title dedup
	modulePath   func(string) string
	metrics      *core.FileScanMetrics
	progress     func(core.FileProgress)
	filesScanned int
}

func (st *scanState) updateMetrics(update func(*core.FileScanMetrics)) {
	if st.metrics == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	update(st.metrics)
}

func (st *scanState) skipFile(reason string) {
	st.updateMetrics(func(m *core.FileScanMetrics) {
		if m.FileSkipReasons == nil {
			m.FileSkipReasons = map[string]int{}
		}
		m.FilesSkipped++
		m.FileSkipReasons[reason]++
	})
}

func (st *scanState) recordFileReason(reason string) {
	st.updateMetrics(func(m *core.FileScanMetrics) {
		if m.FileSkipReasons == nil {
			m.FileSkipReasons = map[string]int{}
		}
		m.FileSkipReasons[reason]++
	})
}

func (st *scanState) excludeDirectory(reason string) {
	st.updateMetrics(func(m *core.FileScanMetrics) {
		if m.DirectorySkipReasons == nil {
			m.DirectorySkipReasons = map[string]int{}
		}
		m.DirectoriesExcluded++
		m.DirectorySkipReasons[reason]++
	})
}

func appendBoundedYARAStderr(existing, next string) string {
	next = strings.TrimSpace(next)
	if next == "" {
		return existing
	}
	if existing != "" {
		existing += "\n"
	}
	const limit = 2048
	remaining := limit - len(existing)
	if remaining <= 0 {
		return existing[:limit]
	}
	if len(next) > remaining {
		next = next[:remaining]
	}
	return existing + next
}

var endogenousCorvusSignatures = map[string]map[string]bool{
	"RECON_BLOODHOUND": {
		"bloodhound": true, "sharphound": true, "invoke-bloodhound": true,
	},
	"LATERAL_CME": {
		"crackmapexec": true, "invoke-smbexec": true,
	},
	"LATERAL_CRACKMAPEXEC": {
		"crackmapexec": true, "invoke-smbexec": true, "invoke-wmiexec": true,
	},
	"LATERAL_IMPACKET": {
		"secretsdump": true, "gettgt": true, "getst": true, "ntlmrelayx": true,
	},
	"PRIVESC_POTATO": {
		"juicypotato": true, "printspoofer": true, "godpotato": true,
	},
}

var endogenousCorvusYARARules = map[string]bool{
	"malware_rules:PowerShell_Invoke_Mimikatz":                     true,
	"malware_rules:PowerShell_Empire":                              true,
	"malware_rules:Impacket_Tools":                                 true,
	"malware_rules:Suspicious_PE_Packer":                           true,
	"stealer_loader_rules:Loader_BazarLoader":                      true,
	"stealer_loader_rules:Loader_IcedID":                           true,
	"stealer_loader_rules:HackTool_Rubeus":                         true,
	"suspicious_indicators:Suspicious_PowerShell_Download_Execute": true,
}

func executableModulePath(path string) string {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return ""
	}
	return info.Path
}

func isEndogenousCorvusSignature(modulePath, signatureID string, matched []string) bool {
	vocabulary := endogenousCorvusSignatures[signatureID]
	if modulePath != corvusModulePath || len(vocabulary) == 0 || len(matched) == 0 {
		return false
	}
	for _, value := range matched {
		if !vocabulary[strings.ToLower(value)] {
			return false
		}
	}
	return true
}

func hasYARATag(match yaraMatch, tag string) bool {
	for _, candidate := range match.Tags {
		if candidate == tag {
			return true
		}
	}
	return false
}

func isEndogenousCorvusYARAMatch(modulePath string, match yaraMatch) bool {
	if modulePath != corvusModulePath || hasYARATag(match, "corvus_high_specificity") {
		return false
	}
	return endogenousCorvusYARARules[match.Namespace+":"+match.Rule]
}

func classifyYARAMatch(match yaraMatch) (core.EvidenceClass, core.RiskLevel, int) {
	community := strings.HasPrefix(strings.ToLower(match.Namespace), "community_")
	highSpecificity := hasYARATag(match, "corvus_high_specificity")
	if !community && highSpecificity {
		return core.EvidenceConfirmedIndicator, core.RiskHigh, 90
	}
	return core.EvidenceAnomaly, core.RiskHigh, 60
}

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings, _, err := s.ScanWithMetrics(ctx, cfg)
	return findings, err
}

func (s *Scanner) ScanWithMetrics(ctx context.Context, cfg *core.Config) ([]core.Finding, *core.CollectorMetrics, error) {
	metrics := &core.FileScanMetrics{
		FullDisk:             cfg.FullDisk,
		FileSkipReasons:      map[string]int{},
		DirectorySkipReasons: map[string]int{},
		DirectoryReadErrors:  map[string]int{},
	}
	collectorMetrics := &core.CollectorMetrics{FileScan: metrics}
	contentStarted := time.Now()

	var yara *yaraEngine
	var yaraStatus yaraLoadStatus
	if cfg.SigpackDir != "" {
		yara, yaraStatus = loadYaraEngine(ctx, filepath.Join(cfg.SigpackDir, "tp", "yara"), cfg.EnableCommunityYARA, cfg.YARAExecutableSHA256)
		// The curated local list is the only revocation source; no CRL or
		// OCSP request is made during an offline scan.
		wintrust.SetRevokedListPath(filepath.Join(cfg.SigpackDir, "tp", "revoked_certs.txt"))
	} else {
		wintrust.SetRevokedListPath("")
		_, yaraStatus = loadYaraEngine(ctx, "", cfg.EnableCommunityYARA, cfg.YARAExecutableSHA256)
	}
	hashIOCs := collectorutil.LoadHashIOCFile(cfg.SigpackDir, filepath.Join("tp", "bad_hashes.txt"))
	st := &scanState{
		ctx:          ctx,
		badHashes:    hashIOCs.SHA256,
		engine:       loadSignatures(cfg.SigpackDir),
		yara:         yara,
		metrics:      metrics,
		progress:     cfg.FileProgress,
		seenHashes:   map[string]bool{},
		hashPaths:    map[string][]string{},
		hashFindings: map[string][]int{},
		seenTitles:   map[string]bool{},
	}
	metrics.ContentLoadSeconds = time.Since(contentStarted).Seconds()
	metrics.HashIndicatorsLoaded = len(st.badHashes)
	metrics.HashIndicatorsRejectedSHA1 = hashIOCs.RejectedSHA1
	metrics.HashIndicatorsRejectedInvalid = hashIOCs.RejectedInvalid
	metrics.HashIndicatorsLoadError = hashIOCs.LoadError
	metrics.StringSignaturesLoaded = st.engine.count()
	metrics.YARABuildAvailable = yaraStatus.BuildAvailable
	metrics.YARAEnabled = yaraStatus.Enabled
	metrics.YARAExecutableSource = yaraStatus.ExecutableSource
	metrics.YARAExecutableVersion = yaraStatus.ExecutableVersion
	metrics.YARAExecutableSHA256 = yaraStatus.ExecutableSHA256
	metrics.YARASourceFilesLoaded = yaraStatus.SourceFilesLoaded
	metrics.YARARulesLoaded = yaraStatus.RulesLoaded
	metrics.YARALoadFailures = yaraStatus.LoadFailures
	metrics.YARAFailureReason = yaraStatus.FailureReason
	metrics.YARAProcessInvocations = yaraStatus.ProcessInvocations
	metrics.YARAExitCodes = yaraStatus.ExitCodes
	metrics.YARAStderr = yaraStatus.Stderr
	metrics.YARACumulativeSeconds = yaraStatus.Duration.Seconds()
	if len(st.badHashes) > 0 {
		fmt.Printf("  [i] %d bad hashes loaded\n", len(st.badHashes))
	}
	if hashIOCs.RejectedSHA1 > 0 || hashIOCs.RejectedInvalid > 0 {
		fmt.Printf("  [!] %d hash indicator(s) cannot match: %d SHA-1 (only SHA-256 is computed), %d malformed\n",
			hashIOCs.RejectedSHA1+hashIOCs.RejectedInvalid, hashIOCs.RejectedSHA1, hashIOCs.RejectedInvalid)
	}
	if hashIOCs.LoadError != "" {
		fmt.Printf("  [!] hash IOC list could not be read: %s\n", hashIOCs.LoadError)
	}
	fmt.Printf("  [i] %d string signatures loaded\n", st.engine.count())
	if metrics.YARAEnabled {
		fmt.Printf("  [i] YARA enabled: %d compiled rule(s) from %d source file(s), %d load failure(s)\n",
			metrics.YARARulesLoaded, metrics.YARASourceFilesLoaded, metrics.YARALoadFailures)
	} else {
		fmt.Printf("  [!] YARA unavailable: %s\n", metrics.YARAFailureReason)
	}

	// Phase A: collect candidate paths (sequential walk).
	var paths []string
	depthLimit := maxDepth
	if cfg.FullDisk {
		// Full scans intentionally traverse the complete selected filesystem.
		// The directory exclusion list still protects pseudo filesystems and
		// other paths that cannot contain useful executable evidence.
		depthLimit = int(^uint(0) >> 1)
	}
	dirs := scanDirs(cfg)
	metrics.RootsConfigured = len(dirs)
	metrics.MaxDepth = depthLimit
	if len(dirs) == 0 {
		return st.findings, collectorMetrics, core.NewPartialCoverageError(false, "no file roots were discovered")
	}
	discoveryStarted := time.Now()
	for _, dir := range dirs {
		if ctx.Err() != nil {
			metrics.DiscoverySeconds = time.Since(discoveryStarted).Seconds()
			if cfg.FileProgress != nil {
				cfg.FileProgress(core.FileProgress{Phase: "discovery", Discovered: metrics.FilesDiscovered})
			}
			return st.findings, collectorMetrics, ctx.Err()
		}
		st.collect(ctx, dir, 0, depthLimit, &paths)
	}
	metrics.DiscoverySeconds = time.Since(discoveryStarted).Seconds()
	metrics.DiscoveryCompleted = ctx.Err() == nil
	if ctx.Err() != nil {
		if cfg.FileProgress != nil {
			cfg.FileProgress(core.FileProgress{Phase: "discovery", Discovered: metrics.FilesDiscovered})
		}
		return st.findings, collectorMetrics, ctx.Err()
	}
	if cfg.FileProgress != nil {
		cfg.FileProgress(core.FileProgress{Phase: "discovery", Discovered: metrics.FilesDiscovered})
		cfg.FileProgress(core.FileProgress{Phase: "analysis", Total: len(paths)})
	}
	fmt.Printf("  [i] %d target files queued\n", len(paths))

	// Phase B: workers adapt to CPU count, leaving one core free where possible.
	workers := min(4, max(1, runtime.NumCPU()-1))
	analysisStarted := time.Now()
	jobs := make(chan string)
	var wg sync.WaitGroup
	var completed atomic.Int64
	for w := 0; w < workers; w++ {
		workerID := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if cfg.FileWorkers != nil && workerID >= int(cfg.FileWorkers.Load()) {
					select {
					case <-ctx.Done():
						return
					case <-time.After(250 * time.Millisecond):
						continue
					}
				}
				select {
				case <-ctx.Done():
					return
				case p, ok := <-jobs:
					if !ok {
						return
					}
					st.scanFileRecovering(p, strings.ToLower(filepath.Ext(p)))
					n := int(completed.Add(1))
					st.updateMetrics(func(m *core.FileScanMetrics) { m.FilesAnalysisCompleted++ })
					if cfg.FileProgress != nil && (n == len(paths) || n%100 == 0) {
						cfg.FileProgress(core.FileProgress{Phase: "analysis", Completed: n, Total: len(paths)})
					}
				}
			}
		}()
	}
	for _, p := range paths {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			metrics.AnalysisSeconds = time.Since(analysisStarted).Seconds()
			return st.findings, collectorMetrics, ctx.Err()
		case jobs <- p:
		}
	}
	close(jobs)
	wg.Wait()
	metrics.AnalysisSeconds = time.Since(analysisStarted).Seconds()
	metrics.AnalysisCompleted = ctx.Err() == nil && int(completed.Load()) == len(paths)
	if ctx.Err() != nil {
		return st.findings, collectorMetrics, ctx.Err()
	}

	fmt.Printf("  [i] %d files scanned, %d finding(s)\n", st.filesScanned, len(st.findings))
	var coverageIssues []string
	if !metrics.YARAEnabled || metrics.YARALoadFailures > 0 || metrics.FileSkipReasons["yara_scan_error"] > 0 {
		coverageIssues = append(coverageIssues, fmt.Sprintf(
			"YARA coverage unavailable or incomplete: enabled=%t rules=%d load_failures=%d scan_failures=%d reason=%s",
			metrics.YARAEnabled, metrics.YARARulesLoaded, metrics.YARALoadFailures,
			metrics.FileSkipReasons["yara_scan_error"], metrics.YARAFailureReason))
	}
	if hasCoverageLimitingFileScanFailure(metrics) {
		coverageIssues = append(coverageIssues, fmt.Sprintf(
			"file analysis incomplete: directory_read_errors=%d oversized_candidates=%d hash_open_errors=%d hash_read_errors=%d signature_errors=%d yara_stat_errors=%d analysis_panics=%d",
			metrics.DirectorySkipReasons["read_error"], metrics.FileSkipReasons["over_hash_limit"],
			metrics.FileSkipReasons["hash_open_error"], metrics.FileSkipReasons["hash_read_error"], metrics.FileSkipReasons["signature_read_error"]+metrics.FileSkipReasons["signature_stat_error"],
			metrics.FileSkipReasons["yara_stat_error"], metrics.FileSkipReasons["analysis_panic"]))
	}
	if len(coverageIssues) > 0 {
		return st.findings, collectorMetrics, core.NewPartialCoverageError(false, "%s", strings.Join(coverageIssues, "; "))
	}
	return st.findings, collectorMetrics, nil
}

func hasCoverageLimitingFileScanFailure(metrics *core.FileScanMetrics) bool {
	if metrics == nil {
		return false
	}
	if metrics.DirectorySkipReasons["read_error"] > 0 {
		return true
	}
	for _, reason := range []string{
		"metadata_error", "over_hash_limit", "hash_open_error", "hash_read_error", "hash_changed_or_over_limit", "signature_read_error", "signature_changed_or_over_limit", "signature_stat_error", "yara_stat_error", "analysis_panic",
	} {
		if metrics.FileSkipReasons[reason] > 0 {
			return true
		}
	}
	return false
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

func installerEvidenceClass(confidence int) core.EvidenceClass {
	if confidence > 0 {
		return core.EvidenceContext
	}
	return core.EvidenceAnomaly
}

// addFileLocator records the content identity and file metadata observed for
// a content match, so a responder can confirm the same bytes are still there.
// The hash is omitted when hashing failed; it is never guessed.
func addFileLocator(f *core.Finding, sumHex string, info os.FileInfo) {
	if f.Details == nil {
		f.Details = map[string]any{}
	}
	if sumHex != "" {
		f.Details[core.LocatorSHA256] = sumHex
	}
	if info != nil {
		f.Details["size_bytes"] = info.Size()
		f.Details["modified_at"] = info.ModTime().UTC().Format(time.RFC3339)
	}
}

func newYARAFinding(path string, match yaraMatch) core.Finding {
	class, risk, confidence := classifyYARAMatch(match)
	f := core.NewFinding(moduleName, risk,
		fmt.Sprintf("YARA rule match: %s — %s", match.Rule, filepath.Base(path)),
		fmt.Sprintf("File matched YARA rule '%s' (namespace %s).", match.Rule, match.Namespace))
	f.EvidenceClass = class
	f.Confidence = confidence
	f.Details = map[string]any{
		"path": path, "yara_rule": match.Rule, "yara_namespace": match.Namespace,
		"tags": strings.Join(match.Tags, ","), "detection": "YARA",
	}
	if class == core.EvidenceConfirmedIndicator {
		f.MitreID = "T1204.002"
		f.Remediation = "Preserve the file and investigate the validated rule context before response action."
	} else {
		f.MitreID = ""
		f.Remediation = "Review rule provenance, matched content, file provenance, and independent execution evidence."
	}
	return f
}

func (st *scanState) collect(ctx context.Context, dir string, depth, depthLimit int, out *[]string) {
	if depth > depthLimit {
		st.excludeDirectory("depth_limit")
		return
	}
	if depth == 0 {
		st.updateMetrics(func(m *core.FileScanMetrics) { m.RootsAttempted++ })
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if depth == 0 {
			st.updateMetrics(func(m *core.FileScanMetrics) { m.RootsUnavailable++ })
		}
		if depth > 0 && errors.Is(err, os.ErrNotExist) {
			// A directory removed after its parent was listed is no longer
			// part of the live scope; do not confuse churn with denied access.
			st.excludeDirectory("disappeared")
			return
		}
		kind := directoryReadErrorKind(err)
		st.updateMetrics(func(m *core.FileScanMetrics) {
			if m.DirectoryReadErrors == nil {
				m.DirectoryReadErrors = map[string]int{}
			}
			m.DirectoryReadErrors[kind]++
		})
		st.excludeDirectory("read_error")
		return
	}
	for _, e := range entries {
		select {
		case <-ctx.Done():
			return
		default:
		}
		p := filepath.Join(dir, e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			st.skipFile("symlink")
			continue
		}
		if e.IsDir() {
			name := strings.ToLower(e.Name())
			if skipDirNames[name] || strings.HasPrefix(name, "go-build") {
				reason := "basename:" + name
				if strings.HasPrefix(name, "go-build") {
					reason = "prefix:go-build"
				}
				st.excludeDirectory(reason)
				continue // go-build = ephemeral Go test/build caches
			}
			st.collect(ctx, p, depth+1, depthLimit, out)
			continue
		}
		st.updateMetrics(func(m *core.FileScanMetrics) { m.FilesDiscovered++ })
		if st.progress != nil && st.metrics.FilesDiscovered%5000 == 0 {
			st.progress(core.FileProgress{Phase: "discovery", Discovered: st.metrics.FilesDiscovered})
		}
		if !candidateByName(runtime.GOOS, e.Name(), func() bool {
			st.updateMetrics(func(m *core.FileScanMetrics) { m.NativeMagicProbes++ })
			return hasNativeExecutableMagic(p)
		}) {
			st.skipFile("unsupported_type")
			continue
		}
		info, err := e.Info()
		if err != nil {
			st.skipFile("metadata_error")
			continue
		}
		if info.Size() == 0 {
			st.skipFile("empty")
			continue
		}
		if info.Size() > maxHashSize {
			st.skipFile("over_hash_limit")
			continue
		}
		*out = append(*out, p)
		st.updateMetrics(func(m *core.FileScanMetrics) { m.FilesConsidered++ })
	}
}

func directoryReadErrorKind(err error) string {
	switch {
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case errors.Is(err, os.ErrNotExist):
		return "root_not_found"
	default:
		return "other"
	}
}

func candidateByName(goos, name string, nativeMagic func() bool) bool {
	if targetExtensions[strings.ToLower(filepath.Ext(name))] {
		return true
	}
	// The fallback recognizes ELF and Mach-O only, so probing arbitrary
	// non-target files cannot add Windows candidates.
	return goos != "windows" && nativeMagic()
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

// maxAnalysisPanicPaths bounds AnalysisPanicPaths in the report.
const maxAnalysisPanicPaths = 10

// analyzeFile is the per-file analysis step run by workers. It is a variable
// only so tests can inject a panic; production code never reassigns it.
var analyzeFile = (*scanState).scanFile

// scanFileRecovering runs one file's analysis in a worker goroutine and turns
// a panic into a per-file analysis failure. core.Run recovers panics only on
// the collector's own goroutine, so without this a crafted file that trips a
// parser bug would terminate the whole scan. The failure is counted as a
// coverage-limiting skip reason so the collector reports partial coverage
// instead of a clean negative.
func (st *scanState) scanFileRecovering(path, ext string) {
	defer func() {
		failure := recover()
		if failure == nil {
			return
		}
		st.updateMetrics(func(m *core.FileScanMetrics) {
			if m.FileSkipReasons == nil {
				m.FileSkipReasons = map[string]int{}
			}
			m.FilesSkipped++
			m.FileSkipReasons["analysis_panic"]++
			if len(m.AnalysisPanicPaths) < maxAnalysisPanicPaths {
				m.AnalysisPanicPaths = append(m.AnalysisPanicPaths, path)
			}
		})
		message := fmt.Sprint(failure)
		if len(message) > 200 {
			message = message[:200] + "..."
		}
		fmt.Printf("  [!] file analysis panicked and was skipped: %s: %s\n", path, message)
	}()
	analyzeFile(st, path, ext)
}

func (st *scanState) scanFile(path, ext string) {
	st.mu.Lock()
	st.filesScanned++
	seenHashes := st.seenHashes
	if st.metrics != nil {
		st.metrics.FilesAnalysisAttempted++
	}
	st.mu.Unlock() // nothing above can panic

	// ---- Layer 1: hash IOC (+ dedup anchor) ----
	var sumHex string
	hashStarted := time.Now()
	sum, bytesHashed, opened, err := hashFileMeasured(path)
	st.updateMetrics(func(m *core.FileScanMetrics) {
		m.HashCumulativeSeconds += time.Since(hashStarted).Seconds()
		if opened {
			m.FilesOpened++
		}
		if err == nil {
			m.FilesHashed++
			m.BytesHashed += bytesHashed
		}
	})
	if err != nil {
		if errors.Is(err, errFileChanged) || errors.Is(err, errFileOverLimit) {
			st.recordFileReason("hash_changed_or_over_limit")
		} else if opened {
			st.recordFileReason("hash_read_error")
		} else {
			st.recordFileReason("hash_open_error")
		}
	}
	if err == nil {
		sumHex = hex.EncodeToString(sum[:])
		dup := func() bool {
			st.mu.Lock()
			defer st.mu.Unlock()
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
			return dup
		}()
		if dup {
			st.skipFile("duplicate_hash")
			return // identical binary already processed
		}
		if st.badHashes[strings.ToLower(sumHex)] {
			f := core.NewFinding(moduleName, core.RiskCritical,
				"File SHA-256 matched local hash indicator: "+filepath.Base(path),
				"The file's SHA-256 exactly matches an entry in the local hash indicator list (tp/bad_hashes.txt). "+
					"The list does not record the source of each entry; confirm the indicator against its origin before acting on the match.")
			f.EvidenceClass = core.EvidenceConfirmedIndicator
			f.Confidence = 98
			f.Details = map[string]any{
				"path": path, "sha256": sumHex,
				"detection":      "SHA-256 indicator match",
				"indicator_list": "tp/bad_hashes.txt",
			}
			f.MitreID = "T1204.002"
			f.Remediation = "Preserve the file and metadata, prevent further execution, and follow validated incident-response procedures."
			st.addFinding(f)
			st.skipFile("known_hash_short_circuit")
			return // definitive — no further analysis needed
		}
	}
	modulePath := ""
	modulePathChecked := false
	getModulePath := func() string {
		if !modulePathChecked {
			modulePathReader := st.modulePath
			if modulePathReader == nil {
				modulePathReader = executableModulePath
			}
			modulePath = modulePathReader(path)
			modulePathChecked = true
		}
		return modulePath
	}

	// ---- Layer 2: string signatures ----
	signatureStarted := time.Now()
	if info, statErr := os.Stat(path); statErr == nil && info.Size() <= maxSigScanSize {
		if data, readErr := readBoundedFile(path, maxSigScanSize); readErr == nil {
			st.updateMetrics(func(m *core.FileScanMetrics) {
				m.FilesStringScanned++
				m.BytesStringScanned += int64(len(data))
			})
			if ext == ".ps1" {
				if signals := powershellsyntax.LayeredLoaderSignals(string(data)); len(signals) > 0 {
					f := core.NewFinding(moduleName, core.RiskMedium,
						"Layered PowerShell loader syntax in file: "+filepath.Base(path),
						"The file contains Base64 decoding, decryption, decompression, and dynamic script-block creation syntax. File presence does not establish execution or malicious use.")
					f.Kind = "file.powershell_layered_loader_syntax"
					f.EvidenceClass = core.EvidenceAnomaly
					f.Confidence = 80
					f.Details = map[string]any{"path": path, "signals": signals, "detection": "PowerShell syntax"}
					if sumHex != "" {
						f.Details["sha256"] = sumHex
					}
					f.Remediation = "Verify the script's owner and deployment source; inspect independent execution evidence before drawing a security conclusion."
					st.addFinding(f)
				}
			}
			lower := bytes.ToLower(data)
			matches := st.engine.scanContent(ext, lower)
			if len(matches) > 0 {
				modulePath = getModulePath()
			}
			for _, m := range matches {
				if isEndogenousCorvusSignature(modulePath, m.sig.ID, m.matched) {
					continue
				}
				f := core.NewFinding(moduleName,
					severityToRisk(m.sig.Severity),
					fmt.Sprintf("String pattern match: %s - %s", m.sig.Name, filepath.Base(path)),
					fmt.Sprintf("File contains strings associated with %s (%s); this does not establish execution or maliciousness.", m.sig.Name, m.sig.ID))
				f.EvidenceClass = core.EvidenceAnomaly
				f.Confidence = 55
				f.Details = map[string]any{
					"path": path, "signature_id": m.sig.ID,
					"matched_strings": strings.Join(m.matched, ", "),
					"detection":       "Signature Match",
				}
				addFileLocator(&f, sumHex, info)
				f.MitreID = ""
				f.Remediation = "Review the matched strings, file provenance, signature, and independent execution evidence."
				applySignedVendorDowngrade(&f, path)
				st.addFinding(f)
			}
		} else {
			if errors.Is(readErr, errFileOverLimit) || errors.Is(readErr, errFileChanged) {
				st.recordFileReason("signature_changed_or_over_limit")
			} else {
				st.recordFileReason("signature_read_error")
			}
		}
	} else if statErr != nil {
		st.recordFileReason("signature_stat_error")
	} else {
		st.recordFileReason("signature_over_limit")
	}
	st.updateMetrics(func(m *core.FileScanMetrics) {
		m.SignatureCumulativeSeconds += time.Since(signatureStarted).Seconds()
	})

	// ---- Layer 2b: YARA rules (when built with -tags yara) ----
	if st.yara != nil {
		yaraStarted := time.Now()
		if info, statErr := os.Stat(path); statErr == nil && info.Size() <= 32*1024*1024 {
			scanCtx := st.ctx
			if scanCtx == nil {
				scanCtx = context.Background()
			}
			result, scanErr := st.yara.scanFileContext(scanCtx, path)
			st.updateMetrics(func(m *core.FileScanMetrics) {
				m.YARACumulativeSeconds += time.Since(yaraStarted).Seconds()
				m.YARAProcessInvocations += result.Invocations
				if m.YARAExitCodes == nil {
					m.YARAExitCodes = map[string]int{}
				}
				for code, count := range result.ExitCodes {
					m.YARAExitCodes[code] += count
				}
				m.YARAStderr = appendBoundedYARAStderr(m.YARAStderr, result.Stderr)
				if scanErr == nil {
					m.FilesYARAScanned++
					m.BytesYARAScanned += info.Size()
				}
			})
			if scanErr != nil {
				st.recordFileReason("yara_scan_error")
				if result.FailureReason != "" {
					st.recordFileReason("yara_" + result.FailureReason)
				}
			}
			if len(result.Matches) > 0 {
				modulePath = getModulePath()
			}
			for _, m := range result.Matches {
				if isEndogenousCorvusYARAMatch(modulePath, m) {
					continue
				}
				f := newYARAFinding(path, m)
				addFileLocator(&f, sumHex, info)
				if f.EvidenceClass == core.EvidenceAnomaly {
					applySignedVendorDowngrade(&f, path)
					softenTrustedGenericYARA(&f, wintrust.CheckFileSignature(path))
				}
				st.addFinding(f)
			}
		} else if statErr != nil {
			st.recordFileReason("yara_stat_error")
			st.updateMetrics(func(m *core.FileScanMetrics) { m.YARACumulativeSeconds += time.Since(yaraStarted).Seconds() })
		} else {
			st.recordFileReason("yara_over_limit")
			st.updateMetrics(func(m *core.FileScanMetrics) { m.YARACumulativeSeconds += time.Since(yaraStarted).Seconds() })
		}
	}

	// ---- Layer 3: PE heuristics (executables only) ----
	switch ext {
	case ".exe", ".dll", ".scr", ".cpl":
	default:
		return
	}
	peStarted := time.Now()
	pe := analyzePE(path)
	st.updateMetrics(func(m *core.FileScanMetrics) {
		m.PEFilesAnalysisAttempted++
		m.PECumulativeSeconds += time.Since(peStarted).Seconds()
	})
	if pe == nil {
		return
	}
	base := filepath.Base(path)

	hasHeuristics := len(pe.packerSections) > 0 ||
		len(pe.highEntropy) > 0 || len(pe.rwxSections) > 0
	if hasHeuristics && getModulePath() == corvusModulePath {
		st.skipFile("verified_corvus_expected_pe")
		return
	}

	// ---- Signature-aware risk policy (Sprint 7 port, Faz 3) ----
	sig := wintrust.CheckFileSignature(path)

	if conf, shortcut := installerPolicy(sig.Trusted, sig.Revoked, pe.isInstaller, hasHeuristics); shortcut {
		switch conf {
		case 15: // trusted signed installer — audit parity, never silent
			title := fmt.Sprintf("Signed installer package: %s", base)
			if st.tryClaimTitle(title + "|" + sumHex) {
				f := core.NewFinding(moduleName, core.RiskInfo, title,
					"Binary verified against a machine-trusted root AND built by a "+
						"known installer framework — compressed, high-entropy sections are expected. "+
						"Recorded for audit parity; suppressed findings would hide stolen-cert abuse.")
				f.Confidence = 15
				f.EvidenceClass = installerEvidenceClass(conf)
				f.Details = map[string]any{
					"path": path, "sha256": sumHex,
					"fp_reason":       "trusted-signed installer framework",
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
				f.EvidenceClass = installerEvidenceClass(conf)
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
		case 30: // untrusted (or revoked-signed) installer framework
			title := fmt.Sprintf("Installer package: %s", base)
			if st.tryClaimTitle(title + "|" + sumHex) {
				desc := "Binary built by a known installer framework with compressed/high-entropy " +
					"sections — normal for installers, not a packing indicator."
				details := map[string]any{
					"path":      path,
					"sha256":    sumHex,
					"fp_reason": "Installer framework sections",
				}
				if sig.Revoked {
					details["revoked_signer"] = true
					desc += " Signer certificate is on the local revocation list — treat provenance as unverified."
				}
				f := core.NewFinding(moduleName, core.RiskInfo, title, desc)
				f.Confidence = 30
				f.EvidenceClass = installerEvidenceClass(conf)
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
			f.EvidenceClass = core.EvidenceContext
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

	emit := func(kind, title, desc, remediation string, risk core.RiskLevel, conf int, extra map[string]any) {
		if !st.tryClaimTitle(title + "|" + sumHex) {
			return
		}
		f := core.NewFinding(moduleName, risk, title, desc)
		f.Kind = kind
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = conf
		d := map[string]any{"path": path, "sha256": sumHex}
		for k, v := range extra {
			d[k] = v
		}
		f.Details = d
		f.MitreID = ""
		f.Remediation = remediation
		st.addFinding(f)
	}

	if len(pe.packerSections) > 0 {
		emit("file.packed", fmt.Sprintf("Packed executable detected: %s", base),
			fmt.Sprintf("PE contains known packer section(s): %s.", strings.Join(pe.packerSections, ", ")),
			"Verify file provenance and signer; inspect the named packer sections and sandbox only if the file is unexpected.",
			core.RiskHigh, 55,
			map[string]any{"packer_sections": pe.packerSections})
	}
	if len(pe.highEntropy) > 0 {
		emit("file.high_entropy", fmt.Sprintf("High-entropy PE sections: %s", base),
			"PE sections with entropy >7.0 were observed. Compression or encryption can explain this; the measurement alone does not establish packing or maliciousness.",
			"Verify file provenance and signer; inspect the high-entropy sections for expected compression or encryption.",
			core.RiskMedium, 40,
			map[string]any{"high_entropy_sections": pe.highEntropy})
	}
	if len(pe.rwxSections) > 0 {
		emit("file.rwx_section", fmt.Sprintf("RWX PE sections: %s", base),
			"PE has writable+executable sections — possible self-modifying code.",
			"Verify signer and provenance; inspect writable-executable sections and corroborate with runtime behavior.",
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
	out, _, _, err := hashFileMeasured(path)
	return out, err
}

func hashFileMeasured(path string) ([32]byte, int64, bool, error) {
	var out [32]byte
	f, err := os.Open(path)
	if err != nil {
		return out, 0, false, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return out, 0, true, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxHashSize+1))
	if err != nil {
		return out, n, true, err
	}
	if n > maxHashSize {
		return out, n, true, errFileOverLimit
	}
	after, err := f.Stat()
	if err != nil {
		return out, n, true, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || n != before.Size() {
		return out, n, true, errFileChanged
	}
	copy(out[:], h.Sum(nil))
	return out, n, true, nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errFileOverLimit
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || int64(len(data)) != before.Size() {
		return nil, errFileChanged
	}
	return data, nil
}
