package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/rayk0l/corvus/internal/core"
)

type consoleOutput struct {
	mu           sync.Mutex
	w            io.Writer
	color        bool
	lastAnalysis int
}

func newConsole(w io.Writer) *consoleOutput {
	f, ok := w.(*os.File)
	return &consoleOutput{w: w, color: ok && os.Getenv("NO_COLOR") == "" && enableConsoleColor(f)}
}

func (c *consoleOutput) line(message, color string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lineLocked(message, color)
}

func (c *consoleOutput) lineLocked(message, color string) {
	if c.color {
		fmt.Fprintf(c.w, "\x1b[%sm%s\x1b[0m\n", color, message)
		return
	}
	fmt.Fprintln(c.w, message)
}

func (c *consoleOutput) status(message string)  { c.line("[+] "+message, "32") }
func (c *consoleOutput) warning(message string) { c.line("[!] "+message, "33") }
func (c *consoleOutput) error(message string)   { c.line("[x] "+message, "31") }

func (c *consoleOutput) finding(f core.Finding) {
	var b bytes.Buffer
	printFindingTo(&b, f)
	color := "32"
	if f.Risk == core.RiskCritical {
		color = "31"
	} else if f.Risk == core.RiskHigh {
		color = "33"
	}
	c.line(strings.TrimSuffix(b.String(), "\n"), color)
}

func (c *consoleOutput) fileProgress(p core.FileProgress) {
	if p.Phase == "discovery" {
		c.status(fmt.Sprintf("File discovery: %d entries observed; total still unknown", p.Discovered))
		return
	}
	if p.Phase != "analysis" {
		return
	}
	if p.Total == 0 {
		c.status("File analysis: no candidate files; phase complete")
		return
	}
	c.mu.Lock()
	if p.Completed < c.lastAnalysis {
		c.mu.Unlock()
		return
	}
	c.lastAnalysis = p.Completed
	percent := 0.0
	if p.Total > 0 {
		percent = float64(p.Completed) / float64(p.Total) * 100
	}
	c.lineLocked(fmt.Sprintf("[+] File analysis: %d/%d complete (%.1f%% done, %.1f%% remaining)", p.Completed, p.Total, percent, 100-percent), "32")
	c.mu.Unlock()
}

func preflightOutputDir(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(abs, ".corvus-write-check-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	if err := os.Remove(name); err != nil {
		return "", err
	}
	return abs, nil
}
