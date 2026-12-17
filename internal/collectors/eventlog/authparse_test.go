package eventlog

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

const sampleAuth = `Jan 14 02:11:23 srv sshd[19011]: Failed password for invalid user admin from 203.0.113.7 port 41002 ssh2
Jan 14 02:11:25 srv sshd[19013]: Failed password for root from 198.51.100.9 port 55012 ssh2
Jan 14 02:11:26 srv sshd[19013]: Failed password for root from 198.51.100.9 port 55014 ssh2
Jan 14 02:12:02 srv sshd[19120]: Invalid user oracle from 192.0.2.66 port 33011
Jan 14 02:15:44 srv sshd[19222]: Accepted password for deploy from 198.51.100.9 port 55100 ssh2
Jan 14 03:01:09 srv sudo:   alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/alice ; COMMAND=/bin/su -
Jan 14 03:02:41 srv sudo:   bob : 3 incorrect password attempts ; TTY=pts/1
Jan 14 03:05:00 srv sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash
Jan 14 03:06:12 srv sshd[19500]: pam_unix(sshd:session): session opened for user root by (uid=0)
this line is garbage
`

func TestParseAuthLine(t *testing.T) {
	e, ok := ParseAuthLine("Failed password for invalid user admin from 203.0.113.7 port 41002 ssh2")
	if !ok || e.Kind != AuthFailedPassword || e.User != "admin" || e.IP != "203.0.113.7" {
		t.Errorf("failed-password parse: %+v ok=%v", e, ok)
	}
	e, ok = ParseAuthLine("Failed password for root from 198.51.100.9 port 55012 ssh2")
	if !ok || e.Kind != AuthFailedPassword || e.User != "root" || e.IP != "198.51.100.9" {
		t.Errorf("failed-root parse: %+v ok=%v", e, ok)
	}
	e, ok = ParseAuthLine("Accepted publickey for deploy from 10.1.1.5 port 51222 ssh2")
	if !ok || e.Kind != AuthAccepted || e.User != "deploy" {
		t.Errorf("accepted parse: %+v ok=%v", e, ok)
	}
	e, ok = ParseAuthLine("sudo:   alice : user NOT in sudoers ; TTY=pts/0")
	if !ok || e.Kind != AuthSudoDenied || e.User != "alice" {
		t.Errorf("sudo-denied parse: %+v ok=%v", e, ok)
	}
	e, ok = ParseAuthLine("sudo: bob : 3 incorrect password attempts ; TTY=pts/1")
	if !ok || e.Kind != AuthSudoAuthFail {
		t.Errorf("sudo-authfail parse: %+v ok=%v", e, ok)
	}
	e, ok = ParseAuthLine("pam_unix(sshd:session): session opened for user root by (uid=0)")
	if !ok || e.Kind != AuthRootSession {
		t.Errorf("root-session parse: %+v ok=%v", e, ok)
	}
	if _, ok := ParseAuthLine("this line is garbage"); ok {
		t.Error("garbage parsed as event")
	}
}

func TestSummarizeAndFindings(t *testing.T) {
	events := ParseAuthLog(sampleAuth)
	if len(events) != 8 {
		t.Fatalf("events = %d, want 8", len(events))
	}
	for i := 0; i < 5; i++ {
		line := fmt.Sprintf("Jan 14 04:%02d:00 srv sshd[2000%d]: Failed password for admin from 10.0.0.66 port %d ssh2", i, i, 40000+i)
		e, ok := ParseAuthLine(line)
		if !ok {
			t.Fatalf("synthetic line not parsed: %q", line)
		}
		events = append(events, e)
	}
	s := SummarizeAuth(events)

	susp := s.Suspects(20, 2) // test thresholds: high>=20, med>=2
	foundMed := false
	for _, st := range susp {
		if st.IP == "198.51.100.9" && st.Count == 2 {
			foundMed = true
		}
		if st.IP == "203.0.113.7" {
			t.Errorf("single failure should be below med threshold, got %+v", st)
		}
	}
	if !foundMed {
		t.Error("198.51.100.9 expected as medium suspect")
	}

	saf := s.SuccessAfterFailures()
	if len(saf) != 1 || saf[0].IP != "198.51.100.9" {
		t.Errorf("success-after-failures = %+v", saf)
	}

	fs := BuildAuthFindings(s, "/var/log/auth.log")
	joined := ""
	for _, f := range fs {
		joined += f.Title + "|"
	}
	for _, want := range []string{
		"Successful login after failed attempts",
		"Repeated failed authentication from",
		"sudo policy violations",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing finding %q in %q", want, joined)
		}
	}

	assertClassByTitlePrefix(t, fs, "Successful login after failed attempts", core.EvidenceForensicTrace)
	assertClassByTitlePrefix(t, fs, "Repeated failed authentication from", core.EvidenceAnomaly)
	assertClassByTitlePrefix(t, fs, "sudo policy violations", core.EvidenceForensicTrace)
	assertClassByTitlePrefix(t, fs, "Privileged sessions opened", core.EvidenceContext)
	for _, finding := range fs {
		if strings.HasPrefix(finding.Title, "Repeated failed authentication from") {
			remediation := strings.ToLower(finding.Remediation)
			if strings.Contains(remediation, "block") || strings.Contains(remediation, "firewall") {
				t.Fatalf("anomaly remediation is destructive: %s", finding.Remediation)
			}
			if strings.Contains(strings.ToLower(finding.Title+finding.Description), "brute") ||
				!strings.Contains(finding.Description, "do not show that any attempt succeeded") {
				t.Fatalf("failure count is worded as an attack: %q / %q", finding.Title, finding.Description)
			}
		}
	}

}

func assertClassByTitlePrefix(t *testing.T, findings []core.Finding, prefix string, want core.EvidenceClass) {
	t.Helper()
	for _, f := range findings {
		if strings.HasPrefix(f.Title, prefix) {
			if f.EvidenceClass != want {
				t.Fatalf("finding %q evidence class = %s, want %s", f.Title, f.EvidenceClass, want)
			}
			return
		}
	}
	t.Fatalf("finding with title prefix %q not found", prefix)
}

// Failed attempts alone, however many, must not make the endpoint suspicious:
// internet-facing SSH sees them constantly. Only a later success from the
// same source is a forensic trace that may affect the verdict.
func TestFailedAuthenticationAloneDoesNotAffectVerdict(t *testing.T) {
	failuresOnly := &AuthSummary{failed: map[string]int{"203.0.113.7": bruteForceHighAt * 4}, users: map[string]map[string]bool{"203.0.113.7": {"root": true}}}
	failuresOnlyFindings := BuildAuthFindings(failuresOnly, "/var/log/auth.log")
	if len(failuresOnlyFindings) != 1 || failuresOnlyFindings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("findings=%+v", failuresOnlyFindings)
	}
	if v := core.Assess([]core.Result{{Status: core.StatusSuccess, Findings: failuresOnlyFindings}}, true, false).Verdict; v != core.VerdictNoIndicators {
		t.Fatalf("failed attempts alone produced verdict %s", v)
	}
}

// Forensic auth findings may move the verdict, so each must name the log it
// came from; otherwise Validate drops it and the collector turns partial.
func TestAuthFindingsCarrySourceLogLocator(t *testing.T) {
	s := SummarizeAuth(ParseAuthLog(`Jan 14 02:11:25 srv sshd[1]: Failed password for admin from 198.51.100.9 port 1 ssh2
Jan 14 02:11:26 srv sshd[1]: Failed password for admin from 198.51.100.9 port 2 ssh2
Jan 14 02:11:27 srv sshd[1]: Failed password for admin from 198.51.100.9 port 3 ssh2
Jan 14 02:15:44 srv sshd[2]: Accepted password for admin from 198.51.100.9 port 4 ssh2
Jan 14 03:01:09 srv sudo:   alice : user NOT in sudoers ; TTY=pts/0`))
	assertClassByTitlePrefix(t, BuildAuthFindings(s, "x"), "Successful login after failed attempts", core.EvidenceForensicTrace)
	const source = "/var/log/auth.log; /var/log/secure"
	findings := BuildAuthFindings(s, source)
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	for _, f := range findings {
		if got, _ := f.Details[core.LocatorSourceLog].(string); got != source {
			t.Fatalf("%q source_log = %q", f.Title, got)
		}
		if err := f.Validate(); err != nil {
			t.Fatalf("%q: %v", f.Title, err)
		}
	}
	for _, f := range BuildAuthFindings(s, "") {
		if f.EvidenceClass.AffectsThreatAssessment() && f.Validate() == nil {
			t.Fatalf("%q validated without a source locator", f.Title)
		}
	}
}

func successAfterFailureFindings(t *testing.T, log string) []core.Finding {
	t.Helper()
	var out []core.Finding
	for _, f := range BuildAuthFindings(SummarizeAuth(ParseAuthLog(log)), "/var/log/auth.log") {
		if strings.HasPrefix(f.Title, "Successful login after failed attempts") {
			out = append(out, f)
		}
	}
	return out
}

// The trace claims "failed then authenticated", so the accepted login must be
// observed strictly after a failure from the same IP, in event time.
func TestSuccessAfterFailuresRequiresOrder(t *testing.T) {
	cases := []struct {
		name         string
		log          string
		wantFindings int
		wantFailures int
	}{
		{
			name: "failures then success",
			log: `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan 14 02:11:26 srv sshd[1]: Failed password for root from 198.51.100.9 port 2 ssh2
Jan 14 02:15:44 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
			wantFindings: 1, wantFailures: 2,
		},
		{
			name: "success then failures",
			log: `Jan 14 02:10:00 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2
Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan 14 02:11:26 srv sshd[1]: Failed password for root from 198.51.100.9 port 2 ssh2`,
		},
		{
			name: "failure from another IP does not count",
			log: `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2
Jan 14 02:15:44 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		},
		{
			name: "same second is not after",
			log: `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan 14 02:11:25 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		},
		{
			name: "only failures before the success are counted",
			log: `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan 14 02:15:44 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2
Jan 14 02:20:00 srv sshd[1]: Failed password for root from 198.51.100.9 port 4 ssh2`,
			wantFindings: 1, wantFailures: 1,
		},
		{
			name: "year boundary in one buffer",
			log: `Dec 31 23:59:58 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan  1 00:00:05 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
			wantFindings: 1, wantFailures: 1,
		},
		{
			name: "rfc3339 stamps",
			log: `2026-12-17T10:00:00.123456+03:00 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
2026-12-17T10:00:09.000001+03:00 srv sshd[2]: Accepted publickey for deploy from 198.51.100.9 port 3 ssh2`,
			wantFindings: 1, wantFailures: 1,
		},
		{
			name: "macOS log show syslog stamps",
			log: `2026-12-17 10:00:00.123456-0800  localhost sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
2026-12-17 10:00:09.000001-0800  localhost sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
			wantFindings: 1, wantFailures: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := successAfterFailureFindings(t, tc.log)
			if len(fs) != tc.wantFindings {
				t.Fatalf("findings = %d, want %d: %+v", len(fs), tc.wantFindings, fs)
			}
			if tc.wantFindings == 0 {
				return
			}
			f := fs[0]
			if f.EvidenceClass != core.EvidenceForensicTrace || f.Risk != core.RiskMedium || f.Confidence != 65 {
				t.Fatalf("class/risk/conf = %s/%s/%d", f.EvidenceClass, f.Risk, f.Confidence)
			}
			if got := f.Details["failures"]; got != tc.wantFailures {
				t.Fatalf("failures = %v, want %d", got, tc.wantFailures)
			}
			if got := f.Details["accepted_user"]; got != "deploy" {
				t.Fatalf("accepted_user = %v", got)
			}
		})
	}
}

// Without a usable timestamp the sequence is not observed, so no forensic
// trace may be produced; the failure counts still feed the ANOMALY finding.
func TestSuccessAfterFailuresNeedsTimestamps(t *testing.T) {
	cases := map[string]string{
		"no timestamps": `sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
sshd[1]: Failed password for root from 198.51.100.9 port 2 ssh2
sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		"unparseable timestamps": `Foo 99 99:99:99 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Foo 99 99:99:99 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		"success timestamp missing": `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		"failure timestamp missing": `sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
Jan 14 02:15:44 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
		"year-less and absolute stamps are not compared": `Jan 14 02:11:25 srv sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2
2026-01-14T02:15:44+00:00 srv sshd[2]: Accepted password for deploy from 198.51.100.9 port 3 ssh2`,
	}
	for name, log := range cases {
		t.Run(name, func(t *testing.T) {
			s := SummarizeAuth(ParseAuthLog(log))
			for _, f := range BuildAuthFindings(s, "/var/log/auth.log") {
				if f.EvidenceClass == core.EvidenceForensicTrace {
					t.Fatalf("forensic trace without ordered timestamps: %q", f.Title)
				}
			}
			if s.failed["198.51.100.9"] == 0 {
				t.Fatal("failure no longer counted for the anomaly path")
			}
		})
	}
}
