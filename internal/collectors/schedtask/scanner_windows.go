//go:build windows

// Package schedtask implements deep Scheduled Task XML analysis.
// Port of legacy scheduled_task_scanner.py incl. the Sprint 7
// trusted-signature skip for payload binaries.
package schedtask

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/wintrust"
)

const moduleName = "scheduled_task_scanner"

const tasksDir = `C:\Windows\System32\Tasks`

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
	ap(`\bhidden\b|-w\s+hidden|-windowstyle\s+hidden`, "hidden window"),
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
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 512*1024 {
		return nil, fmt.Errorf("unreadable")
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
		return nil, fmt.Errorf("no exec actions")
	}
	return pt, nil
}

// binKey normalises a command to a LOLBin lookup key.
func binKey(command string) string {
	c := strings.ToLower(strings.TrimSpace(strings.Trim(command, `"`)))
	c = filepath.Base(c)
	return strings.TrimSuffix(c, filepath.Ext(c)) + ".exe"
}

// trustedBinary reports whether the payload verifies against a trusted root.
// LOLBins excluded by design — OS interpreters are always signed.
func trustedBinary(command string) bool {
	key := binKey(command)
	if lolbins[key] {
		return false
	}
	clean := strings.Trim(command, `"'`)
	if fi, err := os.Stat(clean); err != nil || fi.IsDir() {
		return false
	}
	return wintrust.CheckFileSignature(clean).Trusted
}

// analyse applies the legacy decision table to one task.
func analyse(t *parsedTask) []core.Finding {
	var out []core.Finding

	for _, act := range t.actions {
		full := strings.TrimSpace(act.Command + " " + act.Arguments)
		if full == "" {
			continue
		}
		key := binKey(act.Command)
		isLolbin := lolbins[key]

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
		switch {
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
		default:
			continue
		}

		f := core.NewFinding(moduleName, risk, title,
			fmt.Sprintf("Task runs %s %s (author: %s).",
				act.Command, truncate(act.Arguments, 120), authorOrUnknown(t)))
		f.Kind = "persistence.scheduled_task"
		f.Confidence = 70
		f.Details = map[string]any{
			"task_name": t.name, "task_path": t.path,
			"command":   truncate(act.Command, 300),
			"arguments": truncate(act.Arguments, 600),
			"hidden":    t.hidden, "elevated": t.elevated,
			"matched_patterns": matched,
			"author":           t.author,
		}
		f.MitreID = "T1053.005"
		f.Remediation = fmt.Sprintf(
			`Review and delete task '%s' if unauthorized: schtasks /delete /tn "%s" /f`,
			t.name, t.name)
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
	err := filepath.Walk(tasksDir, func(p string, info os.FileInfo, err error) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if err != nil || info.IsDir() {
			return nil
		}
		t, err := parseTaskXML(p)
		if err != nil {
			return nil // unreadable/broken XML — skip silently
		}
		count++
		findings = append(findings, analyse(t)...)
		return nil
	})
	if err != nil {
		return findings, fmt.Errorf("enumerate scheduled tasks: %w", err)
	}
	fmt.Printf("  [i] Parsed %d task(s)\n", count)
	return findings, nil
}
