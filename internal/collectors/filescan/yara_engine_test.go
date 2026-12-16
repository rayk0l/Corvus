//go:build windows && yara

package filescan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func loadTestYARAEngine(t *testing.T, dir string, includeCommunity bool) (*yaraEngine, yaraLoadStatus) {
	t.Helper()
	path, err := exec.LookPath("yara.exe")
	if err != nil {
		t.Skip("official yara.exe is not available on PATH")
	}
	sum, err := hashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return loadYaraEngine(context.Background(), dir, includeCommunity, fmt.Sprintf("%x", sum))
}

func TestParseYARAOutputPreservesNamespaceTagsAndPath(t *testing.T) {
	output := "malware_rules:curated_fixture [corvus_high_specificity,windows] C:\\Samples\\file with spaces.exe\n"
	matches, err := parseYARAOutput(bufio.NewScanner(strings.NewReader(output)))
	if err != nil {
		t.Fatal(err)
	}
	want := yaraMatch{
		Rule:      "curated_fixture",
		Namespace: "malware_rules",
		Tags:      []string{"corvus_high_specificity", "windows"},
		Path:      `C:\Samples\file with spaces.exe`,
	}
	if len(matches) != 1 || matches[0].Rule != want.Rule || matches[0].Namespace != want.Namespace ||
		strings.Join(matches[0].Tags, ",") != strings.Join(want.Tags, ",") || matches[0].Path != want.Path {
		t.Fatalf("matches = %+v, want %+v", matches, want)
	}
}

func TestResolveYARAExecutablePrefersVerifiedAdjacentSidecar(t *testing.T) {
	dir := t.TempDir()
	corvusPath := filepath.Join(dir, "corvus.exe")
	yaraPath := filepath.Join(dir, "yara.exe")
	content := []byte("verified-sidecar")
	if err := os.WriteFile(corvusPath, []byte("corvus"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(yaraPath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(content))
	lookPathCalled := false

	resolved, source, gotDigest, err := resolveYARAExecutable(corvusPath, digest, func(string) (string, error) {
		lookPathCalled = true
		return "", os.ErrNotExist
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolved != yaraPath || source != "adjacent" || gotDigest != digest {
		t.Fatalf("resolved=(%q,%q,%q), want (%q,adjacent,%q)", resolved, source, gotDigest, yaraPath, digest)
	}
	if lookPathCalled {
		t.Fatal("PATH fallback was consulted despite an adjacent verified sidecar")
	}
}

func TestResolveYARAExecutableRejectsInvalidAdjacentSidecarWithoutPATHFallback(t *testing.T) {
	dir := t.TempDir()
	corvusPath := filepath.Join(dir, "corvus.exe")
	if err := os.WriteFile(corvusPath, []byte("corvus"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "yara.exe"), []byte("unexpected-sidecar"), 0o600); err != nil {
		t.Fatal(err)
	}
	lookPathCalled := false
	_, _, _, err := resolveYARAExecutable(corvusPath, strings.Repeat("0", 64), func(string) (string, error) {
		lookPathCalled = true
		return "", os.ErrNotExist
	})
	if !errors.Is(err, errYARAExecutableHashMismatch) {
		t.Fatalf("err=%v, want hash mismatch", err)
	}
	if lookPathCalled {
		t.Fatal("invalid adjacent sidecar fell back to PATH")
	}
}

func TestParseYARAVersionAcceptsSupportedMajor(t *testing.T) {
	version, err := parseYARAVersion("4.5.8\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if version != "4.5.8" {
		t.Fatalf("version=%q want 4.5.8", version)
	}
	if _, err := parseYARAVersion("3.11.0\n"); err == nil {
		t.Fatal("unsupported YARA major version was accepted")
	}
}

func TestParseYARARuleCountUsesEngineStatistics(t *testing.T) {
	output := "size of AC transition table        : 3853\nnumber of rules                    : 25\nnumber of strings                  : 159\n"
	count, err := parseYARARuleCount(output)
	if err != nil {
		t.Fatal(err)
	}
	if count != 25 {
		t.Fatalf("rule count=%d want 25", count)
	}
}

func TestLoadYARAEngineKeepsValidRuleFilesWhenOneFailsValidation(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.yar")
	brokenPath := filepath.Join(dir, "broken.yar")
	if err := os.WriteFile(validPath, []byte("rule first_rule { condition: true }\nrule second_rule { condition: true }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(brokenPath, []byte("rule broken { condition: }"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := yaraRuntime{
		executable: `C:\Tools\yara.exe`, source: "path", version: "4.5.8", sha256: strings.Repeat("a", 64),
		run: func(_ context.Context, _ string, args ...string) yaraCommandResult {
			joined := strings.Join(args, " ")
			if strings.Contains(joined, brokenPath) {
				return yaraCommandResult{Spawned: true, ExitCode: 1, Stderr: "syntax error", Err: fmt.Errorf("exit status 1")}
			}
			return yaraCommandResult{Spawned: true, ExitCode: 0, Stdout: "number of rules : 2\n"}
		},
	}

	engine, status := loadYaraEngineWithRuntime(context.Background(), dir, false, runtime)
	if engine == nil {
		t.Fatal("one malformed external rule discarded valid rules")
	}
	if !status.BuildAvailable || !status.Enabled || status.SourceFilesLoaded != 1 || status.RulesLoaded != 2 || status.LoadFailures != 1 {
		t.Fatalf("YARA status = %+v", status)
	}
	if status.ExecutableSource != "path" || status.ExecutableVersion != "4.5.8" || status.ExecutableSHA256 != strings.Repeat("a", 64) {
		t.Fatalf("YARA executable status = %+v", status)
	}
	if status.ProcessInvocations != 2 || status.ExitCodes["0"] != 1 || status.ExitCodes["1"] != 1 || !strings.Contains(status.Stderr, "syntax error") {
		t.Fatalf("YARA validation process status = %+v", status)
	}
}

func TestYARAEngineScansThroughIsolatedSidecar(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "fixture.yar")
	if err := os.WriteFile(rulePath, []byte("rule fixture { condition: true }"), 0o600); err != nil {
		t.Fatal(err)
	}
	sample := filepath.Join(t.TempDir(), "sample with spaces.exe")
	if err := os.WriteFile(sample, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	runtime := yaraRuntime{
		executable: `C:\Tools\yara.exe`, version: "4.5.8", sha256: strings.Repeat("a", 64),
		run: func(_ context.Context, _ string, args ...string) yaraCommandResult {
			if len(args) > 0 && args[0] == "--print-stats" {
				return yaraCommandResult{Spawned: true, Stdout: "number of rules : 1\n"}
			}
			return yaraCommandResult{Spawned: true, Stdout: "fixture:fixture [corvus_high_specificity] " + sample + "\n"}
		},
	}
	engine, status := loadYaraEngineWithRuntime(context.Background(), dir, false, runtime)
	if engine == nil || !status.Enabled {
		t.Fatalf("engine status=%+v", status)
	}

	result, err := engine.scanFileContext(context.Background(), sample)
	if err != nil {
		t.Fatal(err)
	}
	matches := result.Matches
	if len(matches) != 1 || matches[0].Rule != "fixture" || matches[0].Namespace != "fixture" || matches[0].Path != sample {
		t.Fatalf("matches=%+v", matches)
	}
}

func TestRunYARACommandCapturesExitStatusAndStderr(t *testing.T) {
	result := runYARACommand(context.Background(), "cmd.exe", "/d", "/s", "/c", "echo stdout-marker & echo stderr-marker 1>&2 & exit /b 7")
	if result.Err == nil || result.ExitCode != 7 || !result.Spawned {
		t.Fatalf("result err=%v exit=%d, want exit 7", result.Err, result.ExitCode)
	}
	if !strings.Contains(result.Stdout, "stdout-marker") || !strings.Contains(result.Stderr, "stderr-marker") {
		t.Fatalf("result stdout=%q stderr=%q", result.Stdout, result.Stderr)
	}
	if result.Duration <= 0 {
		t.Fatalf("command duration=%s", result.Duration)
	}
}

func TestBoundedYARAOutputRetainsPrefixAndSignalsTruncation(t *testing.T) {
	var output boundedYARAOutput
	output.limit = 5
	if n, err := output.Write([]byte("abcdefgh")); err != nil || n != 8 {
		t.Fatalf("Write() = (%d,%v), want (8,nil)", n, err)
	}
	if output.String() != "abcde" || !output.truncated {
		t.Fatalf("output=%q truncated=%t", output.String(), output.truncated)
	}
}

func TestVerifiedYARARunnerRejectsExecutableReplacement(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "yara.exe")
	if err := os.WriteFile(executable, []byte("expected"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("expected"))
	called := false
	run := verifiedYARARunner(fmt.Sprintf("%x", sum), func(context.Context, string, ...string) yaraCommandResult {
		called = true
		return yaraCommandResult{}
	})
	if err := os.WriteFile(executable, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := run(context.Background(), executable, "--version")
	if result.Err == nil || result.ExitCode != -1 || result.Spawned || called {
		t.Fatalf("result=%+v called=%t", result, called)
	}
	status := yaraLoadStatus{}
	recordYARACommand(&status, result)
	if status.ProcessInvocations != 0 || len(status.ExitCodes) != 0 {
		t.Fatalf("preflight rejection counted as a process: %+v", status)
	}
}

func TestVerifiedYARARunnerPreservesProcessExitWhenExecutableChangesAfterLaunch(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "yara.exe")
	if err := os.WriteFile(executable, []byte("expected"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("expected"))
	run := verifiedYARARunner(fmt.Sprintf("%x", sum), func(context.Context, string, ...string) yaraCommandResult {
		if err := os.WriteFile(executable, []byte("replacement"), 0o600); err != nil {
			t.Fatal(err)
		}
		return yaraCommandResult{Spawned: true, ExitCode: 0}
	})
	result := run(context.Background(), executable, "--version")
	if result.Err == nil || !errors.Is(result.Err, errYARAExecutableIdentity) || !result.Spawned || result.ExitCode != 0 {
		t.Fatalf("result=%+v, want spawned process exit 0 plus identity failure", result)
	}
}

func TestYARASourceBatchesStayWithinWindowsCommandLineLimit(t *testing.T) {
	sources := make([]yaraSource, 0, 200)
	for i := range 200 {
		sources = append(sources, yaraSource{
			namespace: fmt.Sprintf("namespace_%03d", i),
			path:      `C:\Rules\` + strings.Repeat("long-directory-name\\", 8) + fmt.Sprintf("rule-%03d.yar", i),
		})
	}
	batches, err := splitYARASourceBatches(`C:\Tools\yara.exe`, `C:\Samples\target.exe`, sources)
	if err != nil {
		t.Fatal(err)
	}
	if len(batches) < 2 {
		t.Fatalf("batch count=%d, want multiple batches", len(batches))
	}
	for _, batch := range batches {
		args := yaraScanArgs(batch, `C:\Samples\target.exe`)
		if units := yaraCommandLineUnits(`C:\Tools\yara.exe`, args); units > maxYARACommandLineUnits {
			t.Fatalf("batch command line=%d units, limit=%d", units, maxYARACommandLineUnits)
		}
	}
}

func TestYARAEngineDetectsRuleReplacementDuringScan(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "fixture.yar")
	ruleContent := []byte(`rule fixture { condition: true }`)
	if err := os.WriteFile(rulePath, ruleContent, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(ruleContent)
	engine := &yaraEngine{
		sources: []yaraSource{{namespace: "fixture", path: rulePath, sha256: fmt.Sprintf("%x", digest)}},
		runtime: yaraRuntime{executable: `C:\Tools\yara.exe`, run: func(context.Context, string, ...string) yaraCommandResult {
			if err := os.WriteFile(rulePath, []byte(`rule replacement { condition: true }`), 0o600); err != nil {
				t.Fatal(err)
			}
			return yaraCommandResult{Spawned: true, ExitCode: 0}
		}},
	}
	result, err := engine.scanFileContext(context.Background(), filepath.Join(t.TempDir(), "sample.exe"))
	if err == nil || result.Invocations != 1 || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestLoadYARAEngineRejectsUnpinnedSidecar(t *testing.T) {
	engine, status := loadYaraEngine(context.Background(), t.TempDir(), false, "")
	if engine != nil || !status.BuildAvailable || status.Enabled || status.FailureReason != "yara_executable_hash_not_configured" {
		t.Fatalf("engine=%v status=%+v", engine, status)
	}
}

func writeTestYARASource(t *testing.T) yaraSource {
	t.Helper()
	content := []byte(`rule fixture { condition: true }`)
	path := filepath.Join(t.TempDir(), "fixture.yar")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(content)
	return yaraSource{namespace: "fixture", path: path, sha256: fmt.Sprintf("%x", digest)}
}

func TestFileScanMetricsCaptureIsolatedYARAFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sample.ps1")
	if err := os.WriteFile(path, []byte("Write-Output benign"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &yaraEngine{
		sources: []yaraSource{writeTestYARASource(t)},
		runtime: yaraRuntime{executable: `C:\Tools\yara.exe`, run: func(context.Context, string, ...string) yaraCommandResult {
			return yaraCommandResult{Spawned: true, ExitCode: 7, Stderr: "isolated sidecar failure", Err: fmt.Errorf("exit status 7")}
		}},
	}
	metrics := &core.FileScanMetrics{FileSkipReasons: map[string]int{}, YARAExitCodes: map[string]int{}}
	state := &scanState{
		badHashes: map[string]bool{}, engine: &signatureEngine{}, yara: engine, metrics: metrics,
		seenHashes: map[string]bool{}, hashPaths: map[string][]string{}, hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
	}
	state.scanFile(path, ".ps1")

	if metrics.YARAProcessInvocations != 1 || metrics.YARAExitCodes["7"] != 1 || metrics.FilesYARAScanned != 0 {
		t.Fatalf("YARA metrics=%+v", metrics)
	}
	if !strings.Contains(metrics.YARAStderr, "isolated sidecar failure") || metrics.FileSkipReasons["yara_scan_error"] != 1 {
		t.Fatalf("YARA failure details=%+v", metrics)
	}
}

func TestYARAEngineBoundsSidecarRuntime(t *testing.T) {
	engine := &yaraEngine{
		sources: []yaraSource{writeTestYARASource(t)},
		runtime: yaraRuntime{
			executable: `C:\Tools\yara.exe`, scanTimeout: 10 * time.Millisecond,
			run: func(ctx context.Context, _ string, _ ...string) yaraCommandResult {
				<-ctx.Done()
				return yaraCommandResult{Spawned: true, ExitCode: -1, Err: ctx.Err()}
			},
		},
	}
	started := time.Now()
	result, err := engine.scanFileContext(context.Background(), `C:\Samples\sample.exe`)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || result.FailureReason != "timeout" {
		t.Fatalf("result=%+v err=%v, want deadline exceeded", result, err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("sidecar timeout was not bounded")
	}
}

func TestYARAEngineClassifiesSpawnedProcessCrash(t *testing.T) {
	engine := &yaraEngine{
		sources: []yaraSource{writeTestYARASource(t)},
		runtime: yaraRuntime{executable: `C:\Tools\yara.exe`, run: func(context.Context, string, ...string) yaraCommandResult {
			return yaraCommandResult{Spawned: true, ExitCode: -1073741819, Err: errors.New("access violation")}
		}},
	}
	result, err := engine.scanFileContext(context.Background(), `C:\Samples\sample.exe`)
	if err == nil || result.FailureReason != "process_crash" || result.Invocations != 1 || result.ExitCodes["-1073741819"] != 1 {
		t.Fatalf("result=%+v err=%v, want one classified process crash", result, err)
	}
}

// The community/ subtree must stay dormant unless explicitly enabled:
// downloaded third-party packs are opt-in at scan time.
func TestYaraEngineCommunityGate(t *testing.T) {
	dir := t.TempDir()

	write := func(p, content string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "baseline.yar"),
		"rule baseline_ok { strings: $a = \"hello\" condition: $a }")
	write(filepath.Join(dir, "community", "vendor", "pack.yar"),
		"rule community_pack { strings: $a = \"hello\" condition: $a }")

	e, _ := loadTestYARAEngine(t, dir, false)
	if e == nil || e.count() != 1 {
		t.Fatalf("default gate must load only baseline (1 file), got %+v", e)
	}

	e2, _ := loadTestYARAEngine(t, dir, true)
	if e2 == nil || e2.count() != 2 {
		t.Fatalf("enabled gate must load both files (2), got %+v", e2)
	}
}

func TestYaraEngineMatchesExternalRule(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "fixture.yar")
	if err := os.WriteFile(rulePath, []byte(`
rule corvus_fixture_match : corvus_high_specificity {
    strings:
        $marker = "CORVUS_NATIVE_YARA_FIXTURE"
    condition:
        $marker
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	sample := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(sample, []byte("prefix CORVUS_NATIVE_YARA_FIXTURE suffix"), 0o644); err != nil {
		t.Fatal(err)
	}

	engine, _ := loadTestYARAEngine(t, dir, false)
	if engine == nil {
		t.Fatal("native YARA engine did not load external fixture rule")
	}
	matches, err := engine.scanFile(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || matches[0].Rule != "corvus_fixture_match" {
		t.Fatalf("native YARA matches = %+v, want corvus_fixture_match", matches)
	}
}

func TestYaraEngineReportsCompiledRuleAndLoadFailureCounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "valid.yar"), []byte(`
rule first_rule { condition: true }
rule second_rule { condition: true }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.yar"), []byte(`rule broken { condition: }`), 0o644); err != nil {
		t.Fatal(err)
	}

	engine, status := loadTestYARAEngine(t, dir, false)
	if engine == nil {
		t.Fatal("one malformed external rule discarded valid rules")
	}
	if !status.BuildAvailable || !status.Enabled || status.SourceFilesLoaded != 1 || status.RulesLoaded != 2 || status.LoadFailures != 1 {
		t.Fatalf("YARA status = %+v", status)
	}
}

func TestYaraEngineReturnsScanFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "valid.yar"), []byte(`rule valid { condition: true }`), 0o644); err != nil {
		t.Fatal(err)
	}
	engine, _ := loadTestYARAEngine(t, dir, false)
	if engine == nil {
		t.Fatal("native YARA engine unavailable")
	}
	if _, err := engine.scanFile(filepath.Join(t.TempDir(), "missing.exe")); err == nil {
		t.Fatal("missing scan target did not return a YARA scan error")
	}
}

func TestCuratedHighSpecificityYARAPreservedForVerifiedCorvusBuild(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "curated.yar"), []byte(`
rule curated_fixture : corvus_high_specificity {
    strings: $marker = "CURATED_CONFIRMED_FIXTURE"
    condition: $marker
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	engine, _ := loadTestYARAEngine(t, dir, false)
	if engine == nil {
		t.Fatal("native YARA engine unavailable")
	}
	scan := func(t *testing.T, content string) []core.Finding {
		t.Helper()
		path := filepath.Join(t.TempDir(), "corvus.exe")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		st := &scanState{
			badHashes: map[string]bool{}, engine: &signatureEngine{}, yara: engine,
			modulePath: func(string) string { return corvusModulePath },
			seenHashes: map[string]bool{}, hashPaths: map[string][]string{},
			hashFindings: map[string][]int{}, seenTitles: map[string]bool{},
		}
		st.scanFile(path, ".exe")
		return st.findings
	}

	findings := scan(t, "prefix CURATED_CONFIRMED_FIXTURE suffix")
	if len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceConfirmedIndicator || findings[0].Confidence != 90 {
		t.Fatalf("curated positive was suppressed or weakened: %+v", findings)
	}
	if benign := scan(t, "ordinary verified Corvus build content"); len(benign) != 0 {
		t.Fatalf("benign non-match produced YARA finding: %+v", benign)
	}
}

func TestYaraEngineConcurrentScans(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fixture.yar"), []byte(`rule fixture { strings: $a = "CONCURRENT_FIXTURE" condition: $a }`), 0o644); err != nil {
		t.Fatal(err)
	}
	engine, _ := loadTestYARAEngine(t, dir, false)
	if engine == nil {
		t.Fatal("native YARA engine unavailable")
	}
	path := filepath.Join(t.TempDir(), "sample.exe")
	if err := os.WriteFile(path, []byte("CONCURRENT_FIXTURE"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if ctx.Err() != nil {
					return
				}
				matches, err := engine.scanFile(path)
				if err != nil || len(matches) != 1 {
					t.Errorf("concurrent YARA scan matches=%v err=%v", matches, err)
					cancel()
					return
				}
			}
		}()
	}
	wg.Wait()
}

func loadBaselineYARAEngine(t *testing.T) *yaraEngine {
	t.Helper()
	engine, status := loadTestYARAEngine(t, filepath.Join("..", "..", "..", "sigpack", "tp", "yara"), false)
	if engine == nil || !status.Enabled || status.LoadFailures != 0 {
		t.Fatalf("baseline YARA status = %+v", status)
	}
	return engine
}

func scanYARAFixture(t *testing.T, engine *yaraEngine, content string) map[string]bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.bin")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	matches, err := engine.scanFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := make(map[string]bool, len(matches))
	for _, match := range matches {
		rules[match.Rule] = true
	}
	return rules
}

func TestBaselineYARADoesNotPromoteNamesOrGenericLibraryStringsToFamilyAssociations(t *testing.T) {
	engine := loadBaselineYARAEngine(t)
	tests := []struct {
		name    string
		content string
	}{
		{
			name: "family names in research text",
			content: `IcedID BokBot Bumblebee Predator Raccoon BazarLoader BazarBackdoor
Emotet Qakbot qbot Agent Tesla Formbook XLoader PrintNightmare ProxyShell ProxyLogon
REvil Sodinokibi Phobos LockBit AsyncRAT AsyncClient SharpHound BloodHound`,
		},
		{
			name:    "ordinary browser library vocabulary",
			content: `MZ AutoOpen Shell powershell XMLHttp eval( charCodeAt update_ /news/ client_id ews_ ldr_ Steam HideFile`,
		},
		{
			name:    "malware family names and mining vocabulary in a browser script",
			content: `WannaCry BlackCat ALPHV hashrate monero xmrig`,
		},
		{
			name:    "miner protocol without software context",
			content: `stratum+tcp://pool.example`,
		},
		{
			name:    "AMSI implementation vocabulary",
			content: "MZ AmsiInitFailed AmsiUtils AmsiScanBuffer amsiContext",
		},
		{
			name:    "generic punctuation is not Phobos",
			content: "MZ package.[value].@example",
		},
		{
			name:    "ordinary version library imports are not sideloading",
			content: "MZ version.dll dbghelp.dll GetFileVersionInfoW VerQueryValueW VirtualAlloc CreateThread LoadLibraryA",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if matches := scanYARAFixture(t, engine, tt.content); len(matches) != 0 {
				t.Fatalf("benign fixture matched YARA rules: %v", matches)
			}
		})
	}
}

func TestBaselineYARAPreservesRepresentativeMultiIndicatorMatches(t *testing.T) {
	engine := loadBaselineYARAEngine(t)
	tests := []struct {
		name     string
		content  string
		wantRule string
	}{
		{name: "IcedID", content: "MZ IcedID CampaignID license.dat", wantRule: "Loader_IcedID"},
		{name: "Bumblebee", content: "MZ Bumblebee RapportGP.dll group_tag client_id Win32_ComputerSystemProduct", wantRule: "Dropper_Bumblebee"},
		{name: "Predator", content: "MZ PredatorTheThief /api/gate.get Discord Tokens", wantRule: "Stealer_Predator"},
		{name: "Raccoon", content: "MZ RecordBreaker machineId= configId=", wantRule: "Stealer_Raccoon_v2"},
		{name: "BazarLoader", content: "MZ BazarLoader group_tag bot_id", wantRule: "Loader_BazarLoader"},
		{name: "AsyncRAT", content: "MZ AsyncRAT AsyncMutex_ Ports Hosts", wantRule: "AsyncRAT"},
		{name: "Emotet", content: "MZ Emotet CreateServiceW InternetOpenW HttpSendRequestW", wantRule: "APT_Emotet"},
		{name: "Qakbot", content: "MZ qakbot spx= stager_1", wantRule: "APT_Qakbot"},
		{name: "Agent Tesla", content: "MZ Agent Tesla KeyboardHook ScreenCapture PasswordRecovery SmtpClient", wantRule: "APT_AgentTesla"},
		{name: "Formbook", content: "MZ Formbook SbieDll.dll NtCreateUserProcess", wantRule: "APT_Formbook"},
		{name: "LockBit", content: "MZ LockBit Restore-My-Files.txt .lockbit", wantRule: "Ransomware_LockBit"},
		{name: "REvil", content: "MZ REvil -readme.txt \"pk\": \"pid\": \"sub\":", wantRule: "Ransomware_REvil_Sodinokibi"},
		{name: "Phobos", content: "MZ Phobos info.hta All your files have been encrypted due to a security problem", wantRule: "Ransomware_Phobos"},
		{name: "Conti", content: "MZ CONTI CONTI_README .CONTI", wantRule: "Ransomware_Conti"},
		{name: "DLL proxy sideloading", content: "MZ version.dll DllGetClassObject VirtualAlloc CreateThread LoadLibraryA", wantRule: "Suspicious_DLL_Sideloading_Names"},
		{name: "WannaCry binary markers", content: "MZ WannaCry WanaCrypt0r", wantRule: "Ransomware_WannaCry"},
		{name: "BlackCat binary markers", content: "MZ BlackCat ALPHV", wantRule: "Ransomware_BlackCat_ALPHV"},
		{name: "miner protocol and family", content: "stratum+tcp://example xmrig", wantRule: "CryptoMiner"},
		{name: "WSH JavaScript dropper", content: `WScript.Shell .Run( XMLHTTP String.fromCharCode`, wantRule: "Suspicious_JS_Dropper"},
		{name: "AMSI bypass", content: `MZ [Ref].Assembly.GetType( System.Management.Automation.AmsiUtils`, wantRule: "PowerShell_AMSI_Bypass"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := scanYARAFixture(t, engine, tt.content)
			if !matches[tt.wantRule] {
				t.Fatalf("rules = %v, want %s", matches, tt.wantRule)
			}
		})
	}
}
