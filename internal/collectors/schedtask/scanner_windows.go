//go:build windows

// Package schedtask implements deep Scheduled Task XML analysis.
// Port of legacy scheduled_task_scanner.py incl. the Sprint 7
// trusted-signature skip for payload binaries.
package schedtask

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/rayk0l/corvus/internal/collectorutil"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "scheduled_task_scanner"

var tasksDir = filepath.Join(defaultSystemRoot(), "System32", "Tasks")

const maxTaskXMLSize = 512 * 1024

func defaultSystemRoot() string {
	if root := os.Getenv("SystemRoot"); root != "" {
		return root
	}
	return `C:\Windows`
}

var errNoExecActions = errors.New("task has no Exec action")

var lolbins = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true,
	"mshta.exe": true, "certutil.exe": true, "wscript.exe": true,
	"cscript.exe": true, "rundll32.exe": true, "regsvr32.exe": true,
	"bitsadmin.exe": true, "msiexec.exe": true,
}

type argPattern struct {
	re   *regexp.Regexp
	desc string
}

func ap(expr, desc string) argPattern {
	return argPattern{regexp.MustCompile(`(?i)` + expr), desc}
}

var suspiciousArgs = []argPattern{
	ap(`-enc\b|-encodedcommand`, "encoded command"),
	ap(`frombase64string`, "base64 decoding"),
	ap(`\bIEX\b|invoke-expression`, "IEX"),
	ap(`downloadstring|downloadfile`, "download cradle"),
	ap(`https?://`, "remote URL"),
	ap(`\\appdata\\|\\temp\\|\\tmp\\`, "user-writable path target"),
	ap(`javascript:|vbscript:`, "script URI"),
	ap(`/s\s+/n\s+/u\s+/i:`, "squiblydoo"),
	ap(`-w\s+hidden\b|-windowstyle\s+hidden\b`, "hidden window"),
}

type execAction struct {
	Command   string
	Arguments string
}

type taskXML struct {
	Principals struct {
		Principal struct {
			RunLevel string `xml:"RunLevel"`
			UserID   string `xml:"UserID"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		Hidden string `xml:"Hidden"`
	} `xml:"Settings"`
	Author  string `xml:"RegistrationInfo>Author"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

type parsedTask struct {
	name     string
	path     string
	author   string
	hidden   bool
	elevated bool
	windows  bool // under \Microsoft\Windows\ namespace
	actions  []execAction
}

// decodeUTF16 converts BOM-prefixed UTF-16 payloads to UTF-8 text.
// Task Scheduler XML files are typically UTF-16.
func decodeUTF16(data []byte) (string, bool) {
	switch {
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE: // LE BOM
		return utf16Decode(data[2:], false), true
	case len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF: // BE BOM
		return utf16Decode(data[2:], true), true
	}
	return "", false
}

func utf16Decode(b []byte, be bool) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		if be {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
	}
	return string(utf16.Decode(u))
}

func charsetReader(label string, input io.Reader) (io.Reader, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}
	l := strings.ToLower(label)
	switch l {
	case "utf-16", "unicode":
		// BOM inside payload decides endianness; default LE on Windows
		if s, ok := decodeUTF16(data); ok {
			return bytes.NewReader([]byte(s)), nil
		}
		return bytes.NewReader([]byte(utf16Decode(data, false))), nil
	case "utf-16le":
		return bytes.NewReader([]byte(utf16Decode(data, false))), nil
	case "utf-16be":
		return bytes.NewReader([]byte(utf16Decode(data, true))), nil
	}
	return bytes.NewReader(data), nil
}

// normalizeEncoding converts UTF-16 payloads to UTF-8 and rewrites the
// XML declaration so the decoder never needs a UTF-16 charset reader.
func normalizeEncoding(data []byte) []byte {
	if s, ok := decodeUTF16(data); ok {
		return []byte(replaceDecl(s))
	}
	// Mislabeled UTF-8 (decl says UTF-16 but bytes are plain ASCII):
	// rewrite the declaration instead of failing.
	head := data
	if len(head) > 300 {
		head = head[:300]
	}
	if !bytes.ContainsRune(head, 0) &&
		strings.Contains(strings.ToLower(string(head)), `encoding="utf-16`) {
		return []byte(replaceDecl(string(data)))
	}
	return data
}

func replaceDecl(s string) string {
	low := strings.ToLower(s)
	for _, enc := range []string{`utf-16le`, `utf-16be`, `utf-16`, `unicode`} {
		idx := strings.Index(low, `encoding="`+enc+`"`)
		if idx >= 0 {
			return s[:idx] + `encoding="UTF-8"` + s[idx+len(`encoding="`+enc+`"`):]
		}
	}
	return s
}

// parseTaskXML parses one Task Scheduler XML file.
func parseTaskXML(path string) (*parsedTask, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxTaskXMLSize+1))
	if err != nil {
		return nil, err
	}
	return parseTaskData(path, data)
}

func parseTaskData(path string, data []byte) (*parsedTask, error) {
	if len(data) > maxTaskXMLSize {
		return nil, fmt.Errorf("task XML exceeds 512 KiB")
	}
	data = normalizeEncoding(data)
	var t taskXML
	if err := xml.Unmarshal(data, &t); err != nil {
		return nil, err
	}
	pt := &parsedTask{
		path:     path,
		name:     strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)),
		author:   t.Author,
		hidden:   strings.EqualFold(t.Settings.Hidden, "true"),
		elevated: strings.EqualFold(t.Principals.Principal.RunLevel, "HighestAvailable"),
		windows:  strings.Contains(strings.ToLower(path), `\microsoft\windows\`),
	}
	for _, e := range t.Actions.Exec {
		pt.actions = append(pt.actions, execAction{
			Command:   e.Command,
			Arguments: e.Arguments,
		})
	}
	if len(pt.actions) == 0 {
		return nil, errNoExecActions
	}
	return pt, nil
}

// queryTaskDefinition asks the local Task Scheduler service for a task's XML
// when its backing file cannot be opened directly. No remote system or task
// mutation option is passed to schtasks.exe.
func queryTaskDefinition(ctx context.Context, path string) ([]byte, error) {
	rel, err := filepath.Rel(tasksDir, path)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("task path outside task root")
	}
	taskName := `\` + strings.ReplaceAll(rel, string(filepath.Separator), `\`)
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := collectorutil.SystemCommand(queryCtx, "schtasks.exe",
		"/Query", "/TN", taskName, "/XML")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxTaskXMLSize+1))
	if readErr != nil || len(data) > maxTaskXMLSize {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if readErr != nil {
			return nil, fmt.Errorf("read Task Scheduler XML: %w", readErr)
		}
		return nil, fmt.Errorf("Task Scheduler XML exceeds 512 KiB")
	}
	if err := cmd.Wait(); err != nil {
		if queryCtx.Err() != nil {
			return nil, queryCtx.Err()
		}
		return nil, fmt.Errorf("Task Scheduler XML query: %w", err)
	}
	return data, nil
}

func parseTaskWithFallback(ctx context.Context, path string,
	read func(string) (*parsedTask, error), query func(context.Context, string) ([]byte, error)) (*parsedTask, error) {
	task, err := read(path)
	if !errors.Is(err, os.ErrPermission) {
		return task, err
	}
	data, queryErr := query(ctx, path)
	if queryErr != nil {
		return nil, errors.Join(err, queryErr)
	}
	task, queryErr = parseTaskData(path, data)
	if queryErr != nil {
		return nil, errors.Join(err, queryErr)
	}
	return task, nil
}

// binKey normalises a command to a LOLBin lookup key.
func binKey(command string) string {
	c := strings.ToLower(strings.TrimSpace(strings.Trim(command, `"`)))
	c = filepath.Base(c)
	return strings.TrimSuffix(c, filepath.Ext(c)) + ".exe"
}

// Seams so tests can prove a rejected command path never reaches the
// filesystem or WinVerifyTrust.
var (
	statTaskBinary     = os.Stat
	checkTaskSignature = wintrust.CheckFileSignature
)

func taskCommandPath(command string) string {
	return strings.Trim(strings.TrimSpace(command), `"'`)
}

// commandPathAccess returns the path-guard reason when a task command names
// a network, device or unverifiable path, and "" for local paths and bare
// command names. Task XML is attacker-controllable, so the command path is
// checked before any filesystem call.
func commandPathAccess(command string) string {
	reason := pathguard.Reason(pathguard.Check(taskCommandPath(command)))
	if pathguard.Remote(reason) {
		return reason
	}
	return ""
}

// trustedBinary reports whether the payload verifies against a trusted root.
// LOLBins excluded by design — OS interpreters are always signed. A command
// path the path guard rejects is never opened and is never trusted.
func trustedBinary(command string) bool {
	key := binKey(command)
	if lolbins[key] {
		return false
	}
	clean := taskCommandPath(command)
	if pathguard.Check(clean) != nil {
		return false
	}
	if fi, err := statTaskBinary(clean); err != nil || fi.IsDir() {
		return false
	}
	return checkTaskSignature(clean).Trusted
}

// userWritableTaskPath reports whether a task command names a binary under a
// location ordinary users can write to: ProgramData, Users\Public, a user
// temp directory or the Windows temp directory, either as an absolute path
// or as the unexpanded environment form used in task XML. The path guard
// runs first: a path it reports as remote or unverifiable is never
// classified (it is annotated with command_path_access instead). As in
// commandPathAccess, the guard's relative-path reason does not block,
// because unexpanded %VAR% forms are relative to it. The decision is
// lexical: nothing is opened.
func userWritableTaskPath(command string) bool {
	clean := taskCommandPath(command)
	if clean == "" || pathguard.Remote(pathguard.Reason(pathguard.Check(clean))) {
		return false
	}
	p := strings.ToLower(filepath.Clean(strings.ReplaceAll(clean, "/", `\`)))
	root := strings.ToLower(filepath.Clean(defaultSystemRoot()))
	drive := strings.ToLower(filepath.VolumeName(root))
	prefixes := []string{
		`%programdata%\`, `%public%\`, `%temp%\`, `%tmp%\`,
		`%systemroot%\temp\`, `%windir%\temp\`,
		root + `\temp\`,
	}
	if drive != "" {
		prefixes = append(prefixes, drive+`\programdata\`, drive+`\users\public\`)
		if strings.HasPrefix(p, drive+`\users\`) && strings.Contains(p, `\appdata\local\temp\`) {
			return true
		}
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func systemPowerShellCommand(command string) bool {
	command = strings.ToLower(strings.TrimSpace(strings.Trim(strings.TrimSpace(command), `"'`)))
	suffix := `\system32\windowspowershell\v1.0\powershell.exe`
	return command == `%windir%`+suffix || command == `%systemroot%`+suffix ||
		command == strings.ToLower(filepath.Join(defaultSystemRoot(), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"))
}

// analyse applies the legacy decision table to one task.
func analyse(t *parsedTask, sensitive ...bool) []core.Finding {
	includeSensitive := len(sensitive) > 0 && sensitive[0]
	var out []core.Finding

	for _, act := range t.actions {
		full := strings.TrimSpace(act.Command + " " + act.Arguments)
		if full == "" {
			continue
		}
		key := binKey(act.Command)
		isLolbin := lolbins[key]
		pathAccess := commandPathAccess(act.Command)

		var matched []string
		for _, p := range suspiciousArgs {
			if p.re.MatchString(full) {
				matched = append(matched, p.desc)
			}
		}
		if !isLolbin && trustedBinary(act.Command) {
			continue // signed vendor updater/tool — legitimate persistence
		}

		risk := core.RiskLevel(0)
		title := ""
		class := core.EvidenceAnomaly
		confidence := 70
		switch {
		case t.windows && isLolbin && len(matched) == 1 && matched[0] == "hidden window" && systemPowerShellCommand(act.Command):
			// Windows system tasks can launch PowerShell with a hidden window.
			// That argument alone does not justify a suspicious-task alarm.
			risk = core.RiskInfo
			class = core.EvidenceContext
			confidence = 40
			title = fmt.Sprintf("Windows scheduled task uses a hidden PowerShell window: %s", t.name)
		case isLolbin && len(matched) > 0:
			risk = core.RiskHigh
			title = fmt.Sprintf("Suspicious scheduled task: %s (%s)",
				t.name, strings.Join(matched[:min(len(matched), 3)], ", "))
		case t.hidden && !t.windows && !t.authorSafe():
			risk = core.RiskHigh
			title = fmt.Sprintf("Hidden scheduled task: %s", t.name)
		case len(matched) > 0 && !t.windows && !t.authorSafe():
			risk = core.RiskMedium
			if len(matched) >= 2 {
				risk = core.RiskHigh
			}
			title = fmt.Sprintf("Suspicious scheduled task: %s", t.name)
		case isLolbin && t.elevated && !t.windows && !t.authorSafe():
			risk = core.RiskMedium
			title = fmt.Sprintf("Elevated LOLBin task: %s", t.name)
		case userWritableTaskPath(act.Command):
			// Reaching here means trustedBinary()==false: trusted non-LOLBins
			// were skipped above and LOLBins are never trusted. Applies under
			// \Microsoft\Windows\ too, where tasks can be hidden by name.
			risk = core.RiskHigh
			confidence = 75
			title = fmt.Sprintf("Scheduled task action in user-writable location: %s", t.name)
		default:
			continue
		}

		f := core.NewFinding(moduleName, risk, title,
			fmt.Sprintf("Task XML references executable %s (author: %s).",
				act.Command, authorOrUnknown(t)))
		f.Kind = "persistence.scheduled_task"
		f.EvidenceClass = class
		f.Confidence = confidence
		f.Details = map[string]any{
			"task_name": t.name, "task_path": t.path,
			"command": truncate(act.Command, 300),
			"hidden":  t.hidden, "elevated": t.elevated,
			"matched_patterns": matched,
			"author":           t.author,
		}
		if pathAccess != "" {
			f.Details["command_path_access"] = pathAccess
		}
		if includeSensitive {
			f.Details["arguments"] = truncate(act.Arguments, 600)
		}
		f.MitreID = "T1053.005"
		f.Remediation = "Preserve the task XML and related executable, then verify the author, trigger, command provenance, and administrator intent."
		out = append(out, f)
	}
	return out
}

func (t *parsedTask) authorSafe() bool {
	a := strings.ToLower(t.author)
	for _, safe := range []string{"microsoft", "$(@%systemroot%", "google", "opera",
		"adobe", "mozilla", "eset", "fortinet"} {
		if strings.HasPrefix(a, safe) || strings.Contains(a, safe+" ") {
			return true
		}
	}
	return a == ""
}

func authorOrUnknown(t *parsedTask) string {
	if t.author == "" {
		return "unknown"
	}
	return t.author
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	count := 0
	sourcesRead := 0
	fallbackAttempted := 0
	fallbackRecovered := 0
	var failures []error
	query := func(ctx context.Context, path string) ([]byte, error) {
		fallbackAttempted++
		return queryTaskDefinition(ctx, path)
	}
	err := filepath.Walk(tasksDir, func(p string, info os.FileInfo, err error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err != nil {
			failures = append(failures, err)
			return nil
		}
		if info == nil || info.IsDir() {
			return nil
		}
		beforeFallback := fallbackAttempted
		t, err := parseTaskWithFallback(ctx, p, parseTaskXML, query)
		if fallbackAttempted > beforeFallback && (err == nil || errors.Is(err, errNoExecActions)) {
			fallbackRecovered++
		}
		if err != nil {
			if errors.Is(err, errNoExecActions) {
				sourcesRead++
			} else {
				failures = append(failures, fmt.Errorf("task %s: %w", p, err))
			}
			return nil
		}
		sourcesRead++
		count++
		findings = append(findings, analyse(t, cfg.IncludeSensitive)...)
		return nil
	})
	if err != nil {
		return findings, fmt.Errorf("enumerate scheduled tasks: %w", err)
	}
	fmt.Printf("  [i] Parsed %d task(s); Task Scheduler XML fallback recovered %d/%d\n",
		count, fallbackRecovered, fallbackAttempted)
	if err := taskCoverageError(failures, sourcesRead); err != nil {
		return findings, fmt.Errorf("%w; Task Scheduler XML fallback recovered %d/%d",
			err, fallbackRecovered, fallbackAttempted)
	}
	return findings, nil
}

func taskCoverageError(failures []error, sourcesRead int) error {
	if len(failures) == 0 {
		if sourcesRead == 0 {
			return errors.New("no scheduled task definitions were read")
		}
		return nil
	}
	const maxExamples = 3
	examples := errors.Join(failures[:min(len(failures), maxExamples)]...)
	if sourcesRead > 0 {
		return core.NewPartialCoverageError(false,
			"%d scheduled task definitions unavailable after %d successful reads; examples: %v",
			len(failures), sourcesRead, examples)
	}
	return fmt.Errorf("%d scheduled task definitions unavailable; examples: %w", len(failures), examples)
}
