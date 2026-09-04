//go:build linux

// Linux auth intelligence: auth.log / secure files first, journalctl
// fallback. Aggregated findings built by the pure layer.
package eventlog

import (
	"context"
	"fmt"

	"github.com/rayk0l/corvus/internal/core"
)

type Scanner struct{}

func New() *Scanner             { return &Scanner{} }
func (s *Scanner) Name() string { return moduleName }
func (s *Scanner) Heavy() bool  { return false }

func (s *Scanner) Scan(ctx context.Context, cfg *core.Config) ([]core.Finding, error) {
	findings := make([]core.Finding, 0)
	source := ""

	events, existed := collectUnixFileEvents()
	if existed {
		source = "auth log files"
	} else {
		out, ok := runSource(ctx, journalTO, "journalctl", "-q", "--no-pager", "-o", "short", "-S", "-7d", "SYSLOG_FACILITY=AUTH", "SYSLOG_FACILITY=AUTHPRIV")
		if !ok {
			f := core.NewFinding(moduleName, core.RiskInfo,
				"Authentication logs unavailable",
				"No /var/log/auth.log, /var/log/secure, or readable journalctl. Run as root or adm to enable auth auditing.")
			f.Confidence = 100
			findings = append(findings, f)
			return findings, nil
		}
		events = ParseAuthLog(string(out))
		source = "journalctl"
	}

	findings = append(findings, BuildAuthFindings(SummarizeAuth(events))...)
	if len(events) > 0 {
		sum := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Auth audit complete: %d event(s) from %s", len(events), source),
			"Window: trailing 7 days (tail-capped input).")
		sum.Confidence = 100
		findings = append(findings, sum)
	}
	return findings, nil
}
