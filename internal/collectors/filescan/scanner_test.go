package filescan

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestBoundedFileRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.ps1")
	if err := os.WriteFile(path, []byte("ordinary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readBoundedFile(path, 8); err != nil || string(got) != "ordinary" {
		t.Fatalf("bounded read = %q, %v", got, err)
	}
	if _, err := readBoundedFile(path, 7); !errors.Is(err, errFileOverLimit) {
		t.Fatalf("over-limit read = %v", err)
	}
}

func TestSignatureSearchDoesNotCopyLargeFilePerNeedle(t *testing.T) {
	content := make([]byte, 2<<20)
	copy(content[len(content)-12:], "marker-found")
	needle := []byte("marker-found")
	if !contains(content, needle) || contains(content, []byte("missing-marker")) {
		t.Fatal("byte search result changed")
	}
	if allocations := testing.AllocsPerRun(20, func() { contains(content, needle) }); allocations != 0 {
		t.Fatalf("signature search allocated %.1f times per needle", allocations)
	}
}

func TestWindowsScanDirsIncludeAllAccessibleProfiles(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows profile scope")
	}
	cfg := &core.Config{UserProfiles: []core.UserProfile{
		{SID: "one", Path: `C:\Users\One`, Accessible: true},
		{SID: "two", Path: `D:\Profiles\Two`, Accessible: true},
		{SID: "blocked", Path: `C:\Users\Blocked`, Accessible: false},
	}}
	joined := strings.Join(scanDirs(cfg), "|")
	for _, path := range []string{`C:\Users\One\Downloads`, `D:\Profiles\Two\Downloads`} {
		if !strings.Contains(joined, path) {
			t.Fatalf("profile root %s missing from %q", path, joined)
		}
	}
	if strings.Contains(joined, "Blocked") {
		t.Fatalf("inaccessible profile entered scan roots: %q", joined)
	}
}

func TestFullFileScanReportsUnavailableRootAndCancellation(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	cfg := &core.Config{FullDisk: true, FileRoots: []string{missing}}
	result := core.Run(context.Background(), New(), cfg)
	if result.Status != core.StatusPartial || result.Metrics == nil || result.Metrics.FileScan.RootsUnavailable != 1 || result.Metrics.FileScan.AnalysisCompleted == false {
		t.Fatalf("missing root result=%+v", result)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result = core.Run(ctx, New(), cfg)
	if result.Status != core.StatusFailed || result.Metrics == nil || result.Metrics.FileScan.DiscoveryCompleted {
		t.Fatalf("cancelled result=%+v", result)
	}
}

func TestDirectoryChurnDoesNotHideActualReadFailures(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "vanished")
	metrics := &core.FileScanMetrics{}
	st := &scanState{metrics: metrics}
	var paths []string
	st.collect(context.Background(), missing, 1, maxDepth, &paths)
	if metrics.DirectorySkipReasons["disappeared"] != 1 ||
		metrics.DirectorySkipReasons["read_error"] != 0 || hasCoverageLimitingFileScanFailure(metrics) {
		t.Fatalf("transient nested directory classified as coverage failure: %+v", metrics)
	}
	st.collect(context.Background(), missing, 0, maxDepth, &paths)
	if metrics.RootsUnavailable != 1 || metrics.DirectoryReadErrors["root_not_found"] != 1 ||
		!hasCoverageLimitingFileScanFailure(metrics) {
		t.Fatalf("missing configured root was hidden: %+v", metrics)
	}
	if directoryReadErrorKind(os.ErrPermission) != "permission_denied" ||
		directoryReadErrorKind(errors.New("I/O failure")) != "other" {
		t.Fatal("directory read error categories changed")
	}
}

func TestFullFileScanProgressCountsCompletedFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ordinary.ps1"), []byte("Write-Output 'ok'"), 0o600); err != nil {
		t.Fatal(err)
	}
	var progress []core.FileProgress
	cfg := &core.Config{FullDisk: true, FileRoots: []string{root}, FileProgress: func(p core.FileProgress) { progress = append(progress, p) }}
	result := core.Run(context.Background(), New(), cfg)
	if result.Metrics == nil || !result.Metrics.FileScan.AnalysisCompleted || result.Metrics.FileScan.FilesAnalysisCompleted != 1 {
		t.Fatalf("metrics=%+v", result.Metrics)
	}
	if len(progress) < 3 || progress[0].Phase != "discovery" || progress[len(progress)-1].Phase != "analysis" || progress[len(progress)-1].Completed != 1 || progress[len(progress)-1].Total != 1 {
		t.Fatalf("progress=%+v", progress)
	}
}

// A panic while analysing one file must not end the scan: the worker
// recovers, the remaining files are still analysed, and the collector reports
// partial coverage rather than a clean result. The panic is injected while
// st.mu is held to prove recovery does not leave the mutex locked.
func TestFileAnalysisPanicIsRecoveredAsPartialCoverage(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"crafted.ps1", "ordinary-1.ps1", "ordinary-2.ps1", "ordinary-3.ps1"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("Write-Output '"+name+"'"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	original := analyzeFile
	t.Cleanup(func() { analyzeFile = original })
	var analysed atomic.Int64
	analyzeFile = func(st *scanState, path, ext string) {
		if filepath.Base(path) == "crafted.ps1" {
			st.updateMetrics(func(*core.FileScanMetrics) { panic("injected parser failure") })
		}
		analysed.Add(1)
		original(st, path, ext)
	}

	cfg := &core.Config{FullDisk: true, FileRoots: []string{root}}
	done := make(chan core.Result, 1)
	go func() { done <- core.Run(context.Background(), New(), cfg) }()
	var result core.Result
	select {
	case result = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("file scan did not finish after a recovered panic (mutex left locked?)")
	}

	if result.Status != core.StatusPartial || !errors.Is(result.Err, core.ErrPartialCoverage) || result.AssessmentCoverageSufficient {
		t.Fatalf("status=%s err=%v sufficient=%t", result.Status, result.Err, result.AssessmentCoverageSufficient)
	}
	if !strings.Contains(result.Error, "analysis_panics=1") {
		t.Fatalf("coverage error does not name the panic: %q", result.Error)
	}
	m := result.Metrics.FileScan
	if got := analysed.Load(); got != 3 {
		t.Fatalf("files analysed after the panic=%d want 3", got)
	}
	if m.FileSkipReasons["analysis_panic"] != 1 || len(m.AnalysisPanicPaths) != 1 ||
		filepath.Base(m.AnalysisPanicPaths[0]) != "crafted.ps1" {
		t.Fatalf("panic not recorded per file: reasons=%v paths=%v", m.FileSkipReasons, m.AnalysisPanicPaths)
	}
	if m.FilesAnalysisCompleted != 4 || !m.AnalysisCompleted {
		t.Fatalf("worker pool did not drain the queue: completed=%d analysis_completed=%t", m.FilesAnalysisCompleted, m.AnalysisCompleted)
	}
}

func TestAnalysisPanicPathsAreBounded(t *testing.T) {
	original := analyzeFile
	t.Cleanup(func() { analyzeFile = original })
	analyzeFile = func(*scanState, string, string) { panic("injected") }
	metrics := &core.FileScanMetrics{}
	st := &scanState{metrics: metrics}
	for i := 0; i < maxAnalysisPanicPaths+5; i++ {
		st.scanFileRecovering(filepath.Join("dir", "f"+strconv.Itoa(i)+".exe"), ".exe")
	}
	if metrics.FileSkipReasons["analysis_panic"] != maxAnalysisPanicPaths+5 || len(metrics.AnalysisPanicPaths) != maxAnalysisPanicPaths {
		t.Fatalf("reasons=%v paths=%d", metrics.FileSkipReasons, len(metrics.AnalysisPanicPaths))
	}
	if !hasCoverageLimitingFileScanFailure(metrics) {
		t.Fatal("analysis panic must limit coverage")
	}
}

func TestLayeredPowerShellFileObservationIsSupportingAndRedacted(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         bool
	}{
		{"layered", `$data=[Convert]::FromBase64String('SECRET_VALUE'); $plain=Invoke-AesDecrypt $data; $gz=[IO.Compression.GZipStream]::new($plain); $sb=[ScriptBlock]::Create($code); & $sb`, true},
		{"benign packaging", `$data=[Convert]::FromBase64String($text); $plain=Invoke-AesDecrypt $data; $gz=[IO.Compression.GZipStream]::new($plain)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sample.ps1")
			if err := os.WriteFile(path, []byte(tc.source), 0o600); err != nil {
				t.Fatal(err)
			}
			st := &scanState{badHashes: map[string]bool{}, engine: &signatureEngine{}, seenHashes: map[string]bool{}, hashPaths: map[string][]string{}, hashFindings: map[string][]int{}, seenTitles: map[string]bool{}}
			st.scanFile(path, ".ps1")
			var hit *core.Finding
			for i := range st.findings {
				if st.findings[i].Kind == "file.powershell_layered_loader_syntax" {
					hit = &st.findings[i]
				}
			}
			if (hit != nil) != tc.want {
				t.Fatalf("hit=%v want=%t", hit, tc.want)
			}
			if hit != nil {
				if hit.EvidenceClass != core.EvidenceAnomaly || core.Assess([]core.Result{{Findings: []core.Finding{*hit}}}, true, false).Verdict != core.VerdictNoIndicators {
					t.Fatalf("syntax escalated: %+v", hit)
				}
				if strings.Contains(fmt.Sprint(hit), "SECRET_VALUE") {
					t.Fatal("script content leaked into finding")
				}
			}
		})
	}
}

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

func TestSignatureEngineDoesNotIdentifyFamilyFromOnlyShortGenericTokens(t *testing.T) {
	eng := &signatureEngine{sigs: []signatureDef{{
		ID: "LATERAL_IMPACKET", Name: "Impacket Toolkit", Severity: "CRITICAL",
		Strings:  []string{"secretsdump", "getTGT", "getST", "ntlmrelayx"},
		MatchAny: true, FileTypes: []string{".exe"},
	}}}
	if matches := eng.scanContent(".exe", []byte("getTGT getST")); len(matches) != 0 {
		t.Fatalf("generic PingCastle strings identified Impacket: %+v", matches)
	}
}

func TestStringSignatureFindingIsSupportingAnomaly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, []byte("prefix sekurlsa::logonpasswords suffix"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &scanState{
		badHashes: map[string]bool{},
		engine: &signatureEngine{sigs: []signatureDef{{
			ID: "TEST_STRING", Name: "Test family", Severity: "CRITICAL",
			Strings: []string{"sekurlsa::logonpasswords"}, MatchAny: true,
			FileTypes: []string{".exe"},
		}}},
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) != 1 {
		t.Fatalf("got %d findings, want one string observation", len(st.findings))
	}
	f := st.findings[0]
	if f.EvidenceClass != core.EvidenceAnomaly || f.Confidence != 55 || f.MitreID != "" {
		t.Fatalf("string finding semantics = class %s confidence %d mitre %q", f.EvidenceClass, f.Confidence, f.MitreID)
	}
	content := []byte("prefix sekurlsa::logonpasswords suffix")
	wantSum := sha256.Sum256(content)
	if got, _ := f.Details[core.LocatorSHA256].(string); got != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("string finding sha256 = %q", got)
	}
	if got, _ := f.Details["size_bytes"].(int64); got != int64(len(content)) {
		t.Fatalf("size_bytes = %v", f.Details["size_bytes"])
	}
	if got, _ := f.Details["modified_at"].(string); got == "" {
		t.Fatal("modified_at missing")
	}
	combined := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	for _, forbidden := range []string{"malware signature", "delete", "quarantine", "executed"} {
		if strings.Contains(combined, forbidden) {
			t.Errorf("string-only finding contains unsupported %q claim: %s", forbidden, combined)
		}
	}
}

func TestCorvusBuildIdentitySkipsOnlyEndogenousStringCollision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "renamed-scanner.exe")
	if err := os.WriteFile(path, []byte("SharpHound Invoke-BloodHound"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &scanState{
		badHashes: map[string]bool{},
		engine: &signatureEngine{sigs: []signatureDef{{
			ID: "RECON_BLOODHOUND", Name: "BloodHound", Severity: "CRITICAL",
			Strings: []string{"SharpHound", "Invoke-BloodHound"}, MatchAny: true,
			FileTypes: []string{".exe"},
		}}},
		modulePath: func(string) string { return "github.com/rayk0l/corvus/cmd/corvus" },
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) != 0 {
		t.Fatalf("Corvus endogenous strings produced findings: %+v", st.findings)
	}

	st.modulePath = func(string) string { return "example.com/not-corvus" }
	st.seenHashes = map[string]bool{}
	st.hashPaths = map[string][]string{}
	st.findings = nil
	st.scanFile(path, ".exe")
	if len(st.findings) != 1 || st.findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("non-Corvus file received identity exemption: %+v", st.findings)
	}
}

func TestCorvusEndogenousSignatureIDsAreExplicitlyBounded(t *testing.T) {
	module := "github.com/rayk0l/corvus/cmd/corvus"
	for id, matched := range map[string][]string{
		"RECON_BLOODHOUND":     {"SharpHound"},
		"LATERAL_CME":          {"CrackMapExec"},
		"LATERAL_CRACKMAPEXEC": {"CrackMapExec", "Invoke-SMBExec", "Invoke-WMIExec"},
		"LATERAL_IMPACKET":     {"secretsdump"},
		"PRIVESC_POTATO":       {"PrintSpoofer"},
	} {
		if !isEndogenousCorvusSignature(module, id, matched) {
			t.Errorf("known endogenous signature %q not suppressed for exact Corvus identity", id)
		}
	}
	for _, tc := range []struct {
		module, id string
		matched    []string
	}{
		{module: "", id: "RECON_BLOODHOUND", matched: []string{"SharpHound"}},
		{module: "example.com/not-corvus", id: "RECON_BLOODHOUND", matched: []string{"SharpHound"}},
		{module: module, id: "UNRELATED_RULE", matched: []string{"SharpHound"}},
		{module: module, id: "RECON_BLOODHOUND", matched: []string{"unrelated-content"}},
	} {
		if isEndogenousCorvusSignature(tc.module, tc.id, tc.matched) {
			t.Errorf("unexpected identity exemption for module=%q id=%q", tc.module, tc.id)
		}
	}
}

func TestPEHeuristicsRemainSupportingAnomalies(t *testing.T) {
	high := make([]byte, 4096)
	for i := range high {
		high[i] = byte(i % 251)
	}
	path := makePE(t, []peSectionSpec{{".odd", high, 0xE0000020}}, nil)
	st := &scanState{
		badHashes: map[string]bool{}, engine: &signatureEngine{},
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) == 0 {
		t.Fatal("expected PE heuristic observations")
	}
	for _, f := range st.findings {
		if f.EvidenceClass != core.EvidenceAnomaly {
			t.Errorf("%s class=%s want ANOMALY", f.Kind, f.EvidenceClass)
		}
		if strings.Contains(strings.ToLower(f.Remediation), "quarantine") {
			t.Errorf("weak PE heuristic recommends quarantine: %+v", f)
		}
	}
}

func TestVerifiedCorvusBuildSuppressesOnlyExpectedPECharacteristics(t *testing.T) {
	high := make([]byte, 4096)
	for i := range high {
		high[i] = byte(i % 251)
	}
	path := makePE(t, []peSectionSpec{{".odd", high, 0xE0000020}}, nil)
	st := &scanState{
		badHashes: map[string]bool{}, engine: &signatureEngine{},
		modulePath: func(string) string { return "github.com/rayk0l/corvus/cmd/corvus" },
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) != 0 {
		t.Fatalf("verified Corvus expected PE characteristics produced noise: %+v", st.findings)
	}
}

func TestPEHeuristicRemediationIsFindingSpecific(t *testing.T) {
	high := make([]byte, 4096)
	for i := range high {
		high[i] = byte(i % 251)
	}
	path := makePE(t, []peSectionSpec{
		{"upx0", []byte("UPX packed section fixture"), 0x60000020},
		{".odd", high, 0xE0000020},
	}, nil)
	st := &scanState{
		badHashes: map[string]bool{}, engine: &signatureEngine{},
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	remediationByKind := map[string]string{}
	for _, finding := range st.findings {
		remediationByKind[finding.Kind] = strings.ToLower(finding.Remediation)
	}
	for kind, required := range map[string][]string{
		"file.packed":       {"packer", "provenance"},
		"file.high_entropy": {"entropy", "provenance"},
		"file.rwx_section":  {"writable", "executable", "runtime"},
	} {
		text := remediationByKind[kind]
		if text == "" {
			t.Errorf("missing %s finding in %+v", kind, st.findings)
			continue
		}
		for _, marker := range required {
			if !strings.Contains(text, marker) {
				t.Errorf("%s remediation %q missing %q", kind, text, marker)
			}
		}
		for _, forbidden := range []string{"delete", "quarantine", "terminate"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("%s remediation is destructive: %q", kind, text)
			}
		}
	}
}

func TestExactHashWinsBeforeVerifiedCorvusExemption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corvus.exe")
	if err := os.WriteFile(path, []byte("known malicious fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st := &scanState{
		badHashes: map[string]bool{fmt.Sprintf("%x", sum): true}, engine: &signatureEngine{},
		modulePath: func(string) string { return "github.com/rayk0l/corvus/cmd/corvus" },
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) != 1 || st.findings[0].EvidenceClass != core.EvidenceConfirmedIndicator {
		t.Fatalf("verified Corvus identity suppressed exact malicious hash: %+v", st.findings)
	}
}

// An exact SHA-256 list match keeps its verdict weight, but the report must
// say what was observed (a list match) and that the entry's source is not
// recorded, rather than asserting the file is malware.
func TestHashIndicatorFindingReportsListMatchNotMalware(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, []byte("hash indicator fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st := &scanState{
		badHashes: map[string]bool{fmt.Sprintf("%x", sum): true}, engine: &signatureEngine{},
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".exe")
	if len(st.findings) != 1 {
		t.Fatalf("findings=%+v", st.findings)
	}
	f := st.findings[0]
	if f.Title != "File SHA-256 matched local hash indicator: sample.exe" {
		t.Fatalf("title=%q", f.Title)
	}
	if !strings.Contains(f.Description, "local hash indicator list") || !strings.Contains(f.Description, "does not record the source") {
		t.Fatalf("description=%q", f.Description)
	}
	for _, text := range []string{f.Title, f.Description, f.Remediation} {
		lower := strings.ToLower(text)
		if strings.Contains(lower, "malicious") || strings.Contains(lower, "malware") {
			t.Fatalf("unsupported claim in report text: %q", text)
		}
	}
	if f.Details["indicator_list"] != "tp/bad_hashes.txt" || f.Details["sha256"] != fmt.Sprintf("%x", sum) {
		t.Fatalf("details=%v", f.Details)
	}
	if v := core.Assess([]core.Result{{Status: core.StatusSuccess, Findings: st.findings}}, true, false).Verdict; v != core.VerdictCompromised {
		t.Fatalf("exact hash indicator verdict=%s want %s", v, core.VerdictCompromised)
	}
}

func TestYARAMatchClassificationUsesProvenanceAndSpecificity(t *testing.T) {
	tests := []struct {
		name  string
		match yaraMatch
		class core.EvidenceClass
		conf  int
	}{
		{name: "curated tagged", match: yaraMatch{Namespace: "malware_rules", Tags: []string{"corvus_high_specificity"}}, class: core.EvidenceConfirmedIndicator, conf: 90},
		{name: "curated untagged", match: yaraMatch{Namespace: "malware_rules"}, class: core.EvidenceAnomaly, conf: 60},
		{name: "community cannot self-promote", match: yaraMatch{Namespace: "community_vendor_rule", Tags: []string{"corvus_high_specificity"}}, class: core.EvidenceAnomaly, conf: 60},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			class, risk, conf := classifyYARAMatch(tt.match)
			if class != tt.class || risk != core.RiskHigh || conf != tt.conf {
				t.Fatalf("classification=(%s,%s,%d), want (%s,HIGH,%d)", class, risk, conf, tt.class, tt.conf)
			}
		})
	}
}

func TestVerifiedCorvusYARASuppressionIsExplicitAndPreservesHighSpecificity(t *testing.T) {
	endogenous := yaraMatch{Namespace: "malware_rules", Rule: "PowerShell_Invoke_Mimikatz"}
	if !isEndogenousCorvusYARAMatch(corvusModulePath, endogenous) {
		t.Fatal("verified Corvus endogenous YARA collision was not recognized")
	}
	for _, match := range []yaraMatch{
		{Namespace: "malware_rules", Rule: "PowerShell_Invoke_Mimikatz", Tags: []string{"corvus_high_specificity"}},
		{Namespace: "community_vendor", Rule: "PowerShell_Invoke_Mimikatz"},
		{Namespace: "malware_rules", Rule: "Unrelated_Rule"},
	} {
		if isEndogenousCorvusYARAMatch(corvusModulePath, match) {
			t.Errorf("unrelated or high-specificity match was suppressed: %+v", match)
		}
	}
	if isEndogenousCorvusYARAMatch("example.com/not-corvus", endogenous) {
		t.Fatal("non-Corvus file received a YARA identity exemption")
	}
}

func TestSupportingYARAFindingUsesNonDestructiveWording(t *testing.T) {
	f := newYARAFinding(`C:\Samples\unknown.exe`, yaraMatch{Rule: "generic_rule", Namespace: "community_pack"})
	if f.EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("class=%s want ANOMALY", f.EvidenceClass)
	}
	text := strings.ToLower(f.Title + " " + f.Description + " " + f.Remediation)
	for _, forbidden := range []string{"quarantine", "delete", "executed", "malicious file"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("supporting YARA wording contains %q: %s", forbidden, text)
		}
	}
}

func TestYARAFindingLocatorRecordsNamespaceHashAndMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	f := newYARAFinding(path, yaraMatch{Rule: "rule_x", Namespace: "malware_rules"})
	addFileLocator(&f, "ab12", info)
	if f.Details["yara_namespace"] != "malware_rules" || f.Details[core.LocatorSHA256] != "ab12" ||
		f.Details["size_bytes"] != int64(3) || f.Details["modified_at"] == "" {
		t.Fatalf("YARA locator details = %+v", f.Details)
	}

	unhashed := newYARAFinding(path, yaraMatch{Rule: "rule_x"})
	addFileLocator(&unhashed, "", nil)
	if _, present := unhashed.Details[core.LocatorSHA256]; present {
		t.Fatal("failed hashing must not produce a sha256 locator")
	}
	if unhashed.Details[core.LocatorPath] != path {
		t.Fatal("path locator must remain when hashing failed")
	}
}

func TestCoverageLimitingFileScanFailures(t *testing.T) {
	tests := []struct {
		name    string
		metrics *core.FileScanMetrics
		want    bool
	}{
		{name: "complete", metrics: &core.FileScanMetrics{FileSkipReasons: map[string]int{"unsupported_type": 10}, DirectorySkipReasons: map[string]int{"depth_limit": 2}}},
		{name: "oversized candidate", metrics: &core.FileScanMetrics{FileSkipReasons: map[string]int{"over_hash_limit": 1}}, want: true},
		{name: "directory unreadable", metrics: &core.FileScanMetrics{DirectorySkipReasons: map[string]int{"read_error": 1}}, want: true},
		{name: "hash open", metrics: &core.FileScanMetrics{FileSkipReasons: map[string]int{"hash_open_error": 1}}, want: true},
		{name: "signature read", metrics: &core.FileScanMetrics{FileSkipReasons: map[string]int{"signature_read_error": 1}}, want: true},
		{name: "YARA stat", metrics: &core.FileScanMetrics{FileSkipReasons: map[string]int{"yara_stat_error": 1}}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasCoverageLimitingFileScanFailure(tt.metrics); got != tt.want {
				t.Fatalf("hasCoverageLimitingFileScanFailure()=%t want %t", got, tt.want)
			}
		})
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

func TestCollectDoesNotQueueUnixMagicOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-specific candidate policy")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "extensionless"), []byte{0x7f, 'E', 'L', 'F'}, 0o755); err != nil {
		t.Fatal(err)
	}
	var paths []string
	new(scanState).collect(context.Background(), dir, 0, maxDepth, &paths)
	if len(paths) != 0 {
		t.Fatalf("Windows collection queued Unix executable magic: %v", paths)
	}
}

func TestCandidatePolicyPreservesPlatformScopeWithoutWindowsMagicProbe(t *testing.T) {
	tests := []struct {
		name       string
		goos       string
		filename   string
		magic      bool
		want       bool
		wantProbes int
	}{
		{name: "Windows target extension", goos: "windows", filename: "sample.exe", want: true},
		{name: "Windows extensionless Unix magic", goos: "windows", filename: "sample", magic: true, want: false},
		{name: "Linux extensionless native magic", goos: "linux", filename: "sample", magic: true, want: true, wantProbes: 1},
		{name: "Linux extensionless plain file", goos: "linux", filename: "sample", want: false, wantProbes: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			probes := 0
			got := candidateByName(tt.goos, tt.filename, func() bool {
				probes++
				return tt.magic
			})
			if got != tt.want || probes != tt.wantProbes {
				t.Fatalf("candidate=%t probes=%d, want candidate=%t probes=%d", got, probes, tt.want, tt.wantProbes)
			}
		})
	}
}

func TestScanFileReportsMeasuredStages(t *testing.T) {
	content := []byte("Write-Output benign")
	path := filepath.Join(t.TempDir(), "benign.ps1")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := &core.FileScanMetrics{FileSkipReasons: map[string]int{}, DirectorySkipReasons: map[string]int{}}
	st := &scanState{
		badHashes: map[string]bool{}, engine: &signatureEngine{}, metrics: metrics,
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
		hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	st.scanFile(path, ".ps1")
	if metrics.FilesAnalysisAttempted != 1 || metrics.FilesOpened != 1 || metrics.FilesHashed != 1 || metrics.FilesStringScanned != 1 {
		t.Fatalf("stage counts = %+v", metrics)
	}
	if metrics.BytesHashed != int64(len(content)) || metrics.BytesStringScanned != int64(len(content)) {
		t.Fatalf("byte counts = %+v, want %d", metrics, len(content))
	}
}

func TestCollectReportsScopeWithoutChangingCandidateSet(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "candidate.exe"), []byte("MZfixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "empty.ps1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large.exe")
	f, err := os.Create(large)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxHashSize + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	excluded := filepath.Join(dir, "node_modules")
	if err := os.Mkdir(excluded, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(excluded, "hidden.exe"), []byte("MZhidden"), 0o600); err != nil {
		t.Fatal(err)
	}

	metrics := &core.FileScanMetrics{FileSkipReasons: map[string]int{}, DirectorySkipReasons: map[string]int{}}
	st := &scanState{metrics: metrics}
	var paths []string
	st.collect(context.Background(), dir, 0, maxDepth, &paths)
	if len(paths) != 1 || filepath.Base(paths[0]) != "candidate.exe" {
		t.Fatalf("candidate set changed: %v", paths)
	}
	if metrics.FilesDiscovered != 4 || metrics.FilesConsidered != 1 || metrics.FilesSkipped != 3 || metrics.DirectoriesExcluded != 1 {
		t.Fatalf("scope metrics = %+v", metrics)
	}
	for reason, want := range map[string]int{"unsupported_type": 1, "empty": 1, "over_hash_limit": 1} {
		if metrics.FileSkipReasons[reason] != want {
			t.Errorf("skip reason %q=%d want %d; all=%v", reason, metrics.FileSkipReasons[reason], want, metrics.FileSkipReasons)
		}
	}
	if metrics.DirectorySkipReasons["basename:node_modules"] != 1 {
		t.Fatalf("directory reasons = %v", metrics.DirectorySkipReasons)
	}
	if !hasCoverageLimitingFileScanFailure(metrics) {
		t.Fatal("oversized executable was counted but did not limit coverage")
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

// Web script extensions must be scan candidates so the webshell string
// signatures can run; unrelated text files stay out of scope.
func TestWebScriptFilesReachSignatureEngine(t *testing.T) {
	const content = "<%@ Page %> var p = new ProcessStartInfo(); p.Arguments = \"cmd.exe /c whoami\";"
	webshell := signatureDef{
		ID: "WEBSHELL_ASPX", Name: "ASPX Web Shell", Severity: "CRITICAL",
		Strings: []string{"ProcessStartInfo", "cmd.exe /c"}, FileTypes: []string{".aspx", ".ashx"},
	}
	tests := []struct {
		name          string
		filename      string
		wantCandidate bool
		wantFindings  int
	}{
		{name: "aspx reaches signature engine", filename: "shell.aspx", wantCandidate: true, wantFindings: 1},
		{name: "ashx reaches signature engine", filename: "handler.ashx", wantCandidate: true, wantFindings: 1},
		{name: "upper-case extension", filename: "SHELL.ASPX", wantCandidate: true, wantFindings: 1},
		{name: "asp is a candidate", filename: "legacy.asp", wantCandidate: true},
		{name: "php is a candidate", filename: "index.php", wantCandidate: true},
		{name: "txt is not a candidate", filename: "notes.txt", wantCandidate: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.filename), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			metrics := &core.FileScanMetrics{FileSkipReasons: map[string]int{}, DirectorySkipReasons: map[string]int{}}
			st := &scanState{
				badHashes: map[string]bool{}, engine: &signatureEngine{sigs: []signatureDef{webshell}}, metrics: metrics,
				seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
				hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
			}
			var paths []string
			st.collect(context.Background(), dir, 0, maxDepth, &paths)
			if got := len(paths) == 1; got != tt.wantCandidate {
				t.Fatalf("candidate=%t (paths %v), want %t", got, paths, tt.wantCandidate)
			}
			if !tt.wantCandidate {
				if metrics.FileSkipReasons["unsupported_type"] != 1 {
					t.Fatalf("skip reasons = %v", metrics.FileSkipReasons)
				}
				return
			}
			st.scanFile(paths[0], strings.ToLower(filepath.Ext(paths[0])))
			if metrics.FilesStringScanned != 1 {
				t.Fatalf("file was not string-scanned: %+v", metrics)
			}
			if len(st.findings) != tt.wantFindings {
				t.Fatalf("findings = %d, want %d: %+v", len(st.findings), tt.wantFindings, st.findings)
			}
			for _, f := range st.findings {
				if f.EvidenceClass != core.EvidenceAnomaly || f.Confidence != 55 {
					t.Fatalf("class/conf = %s/%d, want ANOMALY/55", f.EvidenceClass, f.Confidence)
				}
			}
		})
	}
}
