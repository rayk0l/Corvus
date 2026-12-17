//go:build darwin

// macOS best-effort auth intelligence via unified log (sshd focus).
package eventlog

import (
	"context"
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	args := []string{"show", "--style", "syslog", "--last", macLogWindow, "--predicate", `process == "sshd"`}
	out, ok := runSource(ctx, macLogTO, "log", args...)
	if !ok {
		f := core.NewFinding(moduleName, core.RiskInfo,
			"Unified log query unavailable",
			"'log show' returned nothing (timing or permissions); sshd auth auditing skipped.")
		f.Confidence = 100
		findings = append(findings, f)
		return findings, nil
	}
	events := ParseAuthLog(string(out))
	findings = append(findings, BuildAuthFindings(SummarizeAuth(events), unifiedLogQuery(args))...)
	sum := core.NewFinding(moduleName, core.RiskInfo,
		fmt.Sprintf("Auth audit complete: %d sshd event(s) from unified log", len(events)),
		fmt.Sprintf("Best-effort; window %s (unbounded log show risks stalls).", macLogWindow))
	sum.Confidence = 100
	findings = append(findings, sum)
	return findings, nil
}

// unifiedLogQuery is the source locator for unified-log findings: the exact
// query a responder can rerun to see the same records.
func unifiedLogQuery(args []string) string {
	return "log " + strings.Join(args, " ")
}
