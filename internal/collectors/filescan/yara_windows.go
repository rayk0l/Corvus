//go:build windows && yara

package filescan

// YARA detection is process-isolated behind a hash-pinned official yara.exe.
// A native engine failure therefore degrades coverage instead of corrupting
// the Corvus process. Rules remain external in the local sigpack.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type yaraEngine struct {
	runtime yaraRuntime
	sources []yaraSource
	ruleN   int // source files loaded (legacy-compatible metric)
	status  yaraLoadStatus
}

const (
	maxYARAStdoutBytes      = 1024 * 1024
	maxYARAStderrBytes      = 64 * 1024
	maxYARACommandLineUnits = 30000
)

var nsSanitizer = strings.NewReplacer("\\", "_", "/", "_", ".", "_")

var (
	errYARAExecutableHashInvalid  = errors.New("invalid configured YARA executable SHA-256")
	errYARAExecutableNotFound     = errors.New("YARA executable not found")
	errYARAExecutableHashMismatch = errors.New("YARA executable SHA-256 mismatch")
	errYARAExecutableIdentity     = errors.New("YARA executable identity validation failed")
	errYARARuleIdentity           = errors.New("YARA rule source identity validation failed")
)

func resolveYARAExecutable(corvusExecutable, expectedHash string, lookPath func(string) (string, error)) (path, source, digest string, err error) {
	expectedHash = strings.ToLower(strings.TrimSpace(expectedHash))
	if decoded, decodeErr := hex.DecodeString(expectedHash); decodeErr != nil || len(decoded) != sha256.Size {
		return "", "", "", errYARAExecutableHashInvalid
	}
	adjacent := filepath.Join(filepath.Dir(corvusExecutable), "yara.exe")
	if info, statErr := os.Stat(adjacent); statErr == nil {
		if !info.Mode().IsRegular() {
			return "", "", "", fmt.Errorf("adjacent YARA executable is not a regular file")
		}
		path, source = adjacent, "adjacent"
	} else if !os.IsNotExist(statErr) {
		return "", "", "", fmt.Errorf("inspect adjacent YARA executable: %w", statErr)
	} else {
		path, err = lookPath("yara.exe")
		if err != nil {
			return "", "", "", fmt.Errorf("%w beside Corvus or on PATH", errYARAExecutableNotFound)
		}
		source = "path"
	}
	sum, hashErr := hashFile(path)
	if hashErr != nil {
		return "", "", "", fmt.Errorf("hash YARA executable: %w", hashErr)
	}
	digest = hex.EncodeToString(sum[:])
	if digest != expectedHash {
		return "", "", digest, errYARAExecutableHashMismatch
	}
	return path, source, digest, nil
}

func parseYARAVersion(output string) (string, error) {
	version := strings.TrimSpace(output)
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("invalid YARA version output %q", version)
	}
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("invalid YARA version output %q", version)
		}
		if _, err := strconv.Atoi(part); err != nil {
			return "", fmt.Errorf("invalid YARA version output %q", version)
		}
	}
	if parts[0] != "4" {
		return "", fmt.Errorf("unsupported YARA major version %q", parts[0])
	}
	return version, nil
}

func parseYARARuleCount(output string) (int, error) {
	for _, line := range strings.Split(output, "\n") {
		label, value, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(label) != "number of rules" {
			continue
		}
		count, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || count < 0 {
			return 0, fmt.Errorf("invalid YARA rule count %q", strings.TrimSpace(value))
		}
		return count, nil
	}
	return 0, fmt.Errorf("YARA statistics omitted rule count")
}

type yaraSource struct {
	namespace string
	path      string
	sha256    string
}

type yaraCommandResult struct {
	Stdout          string
	Stderr          string
	StdoutTruncated bool
	StderrTruncated bool
	Spawned         bool
	ExitCode        int
	Err             error
	Duration        time.Duration
}

type yaraScanResult struct {
	Matches       []yaraMatch
	ExitCode      int
	ExitCodes     map[string]int
	Invocations   int
	Stderr        string
	FailureReason string
}

type yaraCommandRunner func(context.Context, string, ...string) yaraCommandResult

type boundedYARAOutput struct {
	bytes.Buffer
	limit     int
	truncated bool
}

func (w *boundedYARAOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := w.limit - w.Len()
	if remaining <= 0 {
		w.truncated = w.truncated || n > 0
		return n, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		w.truncated = true
	}
	_, _ = w.Buffer.Write(p)
	return n, nil
}

func runYARACommand(ctx context.Context, executable string, args ...string) yaraCommandResult {
	started := time.Now()
	stdout := boundedYARAOutput{limit: maxYARAStdoutBytes}
	stderr := boundedYARAOutput{limit: maxYARAStderrBytes}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	return yaraCommandResult{
		Stdout: stdout.String(), Stderr: stderr.String(),
		StdoutTruncated: stdout.truncated, StderrTruncated: stderr.truncated,
		Spawned: cmd.Process != nil, ExitCode: exitCode, Err: err, Duration: time.Since(started),
	}
}

func verifiedYARARunner(expectedHash string, next yaraCommandRunner) yaraCommandRunner {
	return func(ctx context.Context, executable string, args ...string) yaraCommandResult {
		started := time.Now()
		if err := verifyYARAFileHash(executable, expectedHash); err != nil {
			return yaraCommandResult{ExitCode: -1, Err: fmt.Errorf("%w: %v", errYARAExecutableIdentity, err), Stderr: "YARA executable identity validation failed", Duration: time.Since(started)}
		}
		result := next(ctx, executable, args...)
		if err := verifyYARAFileHash(executable, expectedHash); err != nil {
			result.Err = fmt.Errorf("%w: executable changed during invocation: %v", errYARAExecutableIdentity, err)
			result.Stderr = appendBoundedYARAStderr(result.Stderr, "YARA executable identity changed during invocation")
		}
		return result
	}
}

func verifyYARAFileHash(path, expectedHash string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", filepath.Base(path), err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a regular non-symlink file", filepath.Base(path))
	}
	sum, err := hashFile(path)
	if err != nil {
		return fmt.Errorf("hash %s: %w", filepath.Base(path), err)
	}
	if digest := hex.EncodeToString(sum[:]); digest != expectedHash {
		return fmt.Errorf("%s SHA-256 mismatch", filepath.Base(path))
	}
	return nil
}

func recordYARACommand(status *yaraLoadStatus, result yaraCommandResult) {
	if result.Spawned {
		status.ProcessInvocations++
		if status.ExitCodes == nil {
			status.ExitCodes = map[string]int{}
		}
		status.ExitCodes[strconv.Itoa(result.ExitCode)]++
	}
	status.Stderr = appendBoundedYARAStderr(status.Stderr, result.Stderr)
	if result.StdoutTruncated || result.StderrTruncated {
		status.Stderr = appendBoundedYARAStderr(status.Stderr, "YARA child output exceeded the capture limit")
	}
	status.Duration += result.Duration
}

type yaraRuntime struct {
	executable  string
	source      string
	version     string
	sha256      string
	scanTimeout time.Duration
	run         yaraCommandRunner
}

func loadYaraEngineWithRuntime(ctx context.Context, dir string, includeCommunity bool, runtime yaraRuntime) (*yaraEngine, yaraLoadStatus) {
	status := yaraLoadStatus{
		BuildAvailable:    true,
		ExecutableSource:  runtime.source,
		ExecutableVersion: runtime.version,
		ExecutableSHA256:  runtime.sha256,
	}
	if dir == "" {
		status.FailureReason = "rules_directory_not_configured"
		return nil, status
	}
	var files []string
	walkFailures := 0
	rootUnavailable := false
	walkErr := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			walkFailures++
			rootUnavailable = rootUnavailable || path == dir
			return nil
		}
		if entry.IsDir() {
			if !includeCommunity && entry.Name() == "community" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".yar") || strings.HasSuffix(path, ".yara") {
			files = append(files, path)
		}
		return nil
	})
	if walkErr != nil {
		status.FailureReason = "rules_directory_unavailable"
		return nil, status
	}
	status.LoadFailures += walkFailures
	sort.Strings(files)
	if len(files) == 0 {
		if rootUnavailable {
			status.FailureReason = "rules_directory_unavailable"
		} else {
			status.FailureReason = "no_rule_files"
		}
		return nil, status
	}

	engine := &yaraEngine{runtime: runtime}
	for _, path := range files {
		if err := ctx.Err(); err != nil {
			status.FailureReason = "rule_validation_cancelled"
			return nil, status
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			rel = filepath.Base(path)
		}
		namespace := nsSanitizer.Replace(strings.TrimSuffix(rel, filepath.Ext(rel)))
		sum, err := hashFile(path)
		if err != nil {
			status.LoadFailures++
			continue
		}
		digest := hex.EncodeToString(sum[:])
		result := runtime.run(ctx, runtime.executable, "--print-stats", namespace+":"+path, path)
		recordYARACommand(&status, result)
		if result.Err != nil || result.ExitCode != 0 || result.StdoutTruncated || result.StderrTruncated {
			status.LoadFailures++
			continue
		}
		if err := verifyYARAFileHash(path, digest); err != nil {
			status.LoadFailures++
			status.Stderr = appendBoundedYARAStderr(status.Stderr, "YARA rule source changed during validation")
			continue
		}
		rules, err := parseYARARuleCount(result.Stdout + "\n" + result.Stderr)
		if err != nil {
			status.LoadFailures++
			continue
		}
		engine.sources = append(engine.sources, yaraSource{namespace: namespace, path: path, sha256: digest})
		engine.ruleN++
		status.SourceFilesLoaded++
		status.RulesLoaded += rules
	}
	if len(engine.sources) == 0 {
		status.FailureReason = "no_valid_rules"
		return nil, status
	}
	status.Enabled = true
	engine.status = status
	return engine, status
}

func loadYaraEngine(ctx context.Context, dir string, includeCommunity bool, expectedHash string) (*yaraEngine, yaraLoadStatus) {
	status := yaraLoadStatus{BuildAvailable: true}
	if dir == "" {
		status.FailureReason = "rules_directory_not_configured"
		return nil, status
	}
	if strings.TrimSpace(expectedHash) == "" {
		status.FailureReason = "yara_executable_hash_not_configured"
		return nil, status
	}
	corvusExecutable, err := os.Executable()
	if err != nil {
		status.FailureReason = "corvus_executable_path_unavailable"
		return nil, status
	}
	path, source, digest, err := resolveYARAExecutable(corvusExecutable, expectedHash, exec.LookPath)
	if err != nil {
		switch {
		case errors.Is(err, errYARAExecutableHashInvalid):
			status.FailureReason = "yara_executable_hash_invalid"
		case errors.Is(err, errYARAExecutableNotFound):
			status.FailureReason = "yara_executable_not_found"
		case errors.Is(err, errYARAExecutableHashMismatch):
			status.FailureReason = "yara_executable_hash_mismatch"
		default:
			status.FailureReason = "yara_executable_validation_failed"
		}
		return nil, status
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	runner := verifiedYARARunner(digest, runYARACommand)
	probe := runner(probeCtx, path, "--version")
	cancel()
	status.ExecutableSource = source
	status.ExecutableSHA256 = digest
	recordYARACommand(&status, probe)
	if probe.Err != nil || probe.ExitCode != 0 || probe.StdoutTruncated || probe.StderrTruncated {
		status.FailureReason = "yara_executable_probe_failed"
		return nil, status
	}
	version, err := parseYARAVersion(probe.Stdout)
	if err != nil {
		status.FailureReason = "yara_executable_version_invalid"
		return nil, status
	}
	status.ExecutableVersion = version
	engine, loaded := loadYaraEngineWithRuntime(ctx, dir, includeCommunity, yaraRuntime{
		executable:  path,
		source:      source,
		version:     version,
		sha256:      digest,
		run:         runner,
		scanTimeout: 35 * time.Second,
	})
	loaded.ProcessInvocations += status.ProcessInvocations
	if loaded.ExitCodes == nil {
		loaded.ExitCodes = map[string]int{}
	}
	for code, count := range status.ExitCodes {
		loaded.ExitCodes[code] += count
	}
	loaded.Stderr = appendBoundedYARAStderr(status.Stderr, loaded.Stderr)
	loaded.Duration += status.Duration
	if engine != nil {
		engine.status = loaded
	}
	return engine, loaded
}

type yaraMatch struct {
	Rule      string
	Namespace string
	Tags      []string
	Path      string
}

func parseYARAOutput(scanner *bufio.Scanner) ([]yaraMatch, error) {
	var matches []yaraMatch
	for scanner.Scan() {
		line := scanner.Text()
		tagsAt := strings.Index(line, " [")
		pathAt := strings.Index(line, "] ")
		if tagsAt <= 0 || pathAt < tagsAt+2 {
			return nil, fmt.Errorf("invalid YARA output line %q", line)
		}
		qualifiedRule := line[:tagsAt]
		separator := strings.IndexByte(qualifiedRule, ':')
		if separator <= 0 || separator == len(qualifiedRule)-1 {
			return nil, fmt.Errorf("invalid YARA rule identity %q", qualifiedRule)
		}
		var tags []string
		for _, tag := range strings.Split(line[tagsAt+2:pathAt], ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				tags = append(tags, tag)
			}
		}
		path := line[pathAt+2:]
		if path == "" {
			return nil, fmt.Errorf("YARA output omitted target path")
		}
		matches = append(matches, yaraMatch{
			Namespace: qualifiedRule[:separator],
			Rule:      qualifiedRule[separator+1:],
			Tags:      tags,
			Path:      path,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read YARA output: %w", err)
	}
	return matches, nil
}

func (e *yaraEngine) count() int { return e.ruleN }

func (e *yaraEngine) scanFile(path string) ([]yaraMatch, error) {
	result, err := e.scanFileContext(context.Background(), path)
	return result.Matches, err
}

func (e *yaraEngine) scanFileContext(ctx context.Context, path string) (yaraScanResult, error) {
	batches, err := splitYARASourceBatches(e.runtime.executable, path, e.sources)
	if err != nil {
		return yaraScanResult{ExitCode: -1, FailureReason: "command_line_limit"}, err
	}
	scanCtx := ctx
	cancel := func() {}
	if e.runtime.scanTimeout > 0 {
		scanCtx, cancel = context.WithTimeout(ctx, e.runtime.scanTimeout)
	}
	defer cancel()
	result := yaraScanResult{ExitCodes: map[string]int{}}
	for _, batch := range batches {
		if err := verifyYARASources(batch); err != nil {
			result.ExitCode = -1
			result.FailureReason = "rule_identity"
			return result, err
		}
		command := e.runtime.run(scanCtx, e.runtime.executable, yaraScanArgs(batch, path)...)
		result.ExitCode = command.ExitCode
		if command.Spawned {
			result.Invocations++
			result.ExitCodes[strconv.Itoa(command.ExitCode)]++
		}
		result.Stderr = appendBoundedYARAStderr(result.Stderr, strings.TrimSpace(command.Stderr))
		if command.StdoutTruncated || command.StderrTruncated {
			result.FailureReason = "output_limit"
			return result, fmt.Errorf("YARA sidecar output exceeded the capture limit")
		}
		if command.Err != nil || command.ExitCode != 0 {
			switch {
			case errors.Is(command.Err, context.DeadlineExceeded) || errors.Is(scanCtx.Err(), context.DeadlineExceeded):
				result.FailureReason = "timeout"
			case errors.Is(command.Err, errYARAExecutableIdentity):
				result.FailureReason = "executable_identity"
			case command.Spawned && command.ExitCode < 0:
				result.FailureReason = "process_crash"
			case command.ExitCode != -1:
				result.FailureReason = "process_exit"
			default:
				result.FailureReason = "launch_error"
			}
			if command.Err != nil {
				return result, fmt.Errorf("YARA sidecar failed with exit code %d: %s: %w", command.ExitCode, result.Stderr, command.Err)
			}
			return result, fmt.Errorf("YARA sidecar failed with exit code %d: %s", command.ExitCode, result.Stderr)
		}
		matches, err := parseYARAOutput(bufio.NewScanner(strings.NewReader(command.Stdout)))
		if err != nil {
			result.FailureReason = "output_parse"
			return result, err
		}
		result.Matches = append(result.Matches, matches...)
		if err := verifyYARASources(batch); err != nil {
			result.FailureReason = "rule_identity"
			return result, fmt.Errorf("%w: source changed during scan: %v", errYARARuleIdentity, err)
		}
	}
	return result, nil
}

func yaraScanArgs(sources []yaraSource, path string) []string {
	args := []string{"--print-namespace", "--print-tags", "--timeout=30"}
	for _, source := range sources {
		args = append(args, source.namespace+":"+source.path)
	}
	return append(args, path)
}

func yaraCommandLineUnits(executable string, args []string) int {
	// Windows quoting can at most double an argument's UTF-16 units. This
	// conservative estimate leaves headroom below CreateProcess's 32767 limit.
	units := 2*len([]rune(executable)) + 3
	for _, arg := range args {
		units += 2*len([]rune(arg)) + 4
	}
	return units
}

func splitYARASourceBatches(executable, path string, sources []yaraSource) ([][]yaraSource, error) {
	var batches [][]yaraSource
	var current []yaraSource
	for _, source := range sources {
		candidate := append(append([]yaraSource{}, current...), source)
		if yaraCommandLineUnits(executable, yaraScanArgs(candidate, path)) <= maxYARACommandLineUnits {
			current = candidate
			continue
		}
		if len(current) == 0 {
			return nil, fmt.Errorf("YARA rule source path exceeds the Windows command-line limit")
		}
		batches = append(batches, current)
		current = []yaraSource{source}
		if yaraCommandLineUnits(executable, yaraScanArgs(current, path)) > maxYARACommandLineUnits {
			return nil, fmt.Errorf("YARA rule source path exceeds the Windows command-line limit")
		}
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	if len(batches) == 0 {
		return nil, fmt.Errorf("YARA has no validated rule sources")
	}
	return batches, nil
}

func verifyYARASources(sources []yaraSource) error {
	for _, source := range sources {
		if err := verifyYARAFileHash(source.path, source.sha256); err != nil {
			return fmt.Errorf("YARA rule source %s changed: %w", source.namespace, err)
		}
	}
	return nil
}
