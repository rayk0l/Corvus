package eventlog

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

// AuthKind classifies one authentication-relevant log line.
type AuthKind int

const (
	AuthFailedPassword AuthKind = iota
	AuthInvalidUser
	AuthAccepted
	AuthSudoDenied
	AuthSudoAuthFail
	AuthRootSession
)

// AuthEvent is one parsed authentication event. Time is the zero value when
// the line carried no recognizable timestamp. TimeYearless marks classic
// syslog stamps ("Jan 14 02:11:23"), which have no year and are only
// comparable with other year-less stamps.
type AuthEvent struct {
	Kind         AuthKind
	User         string
	IP           string
	Time         time.Time
	TimeYearless bool
}

var (
	reFailedPass = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from (\S+) port`)
	reInvalidUsr = regexp.MustCompile(`Invalid user (\S+) from (\S+)`)
	reAccepted   = regexp.MustCompile(`Accepted (?:password|publickey) for (\S+) from (\S+) port`)
	reSudoDeny   = regexp.MustCompile(`(\S+)\s*:\s*user NOT in sudoers`)
	reSudoFail   = regexp.MustCompile(`sudo:\s+(\S+)\s*:\s*\d+ incorrect password attempt`)
	reRootSess   = regexp.MustCompile(`session opened for user root(?: by|$|\s;)`)
)

// ParseAuthLine recognizes sshd/sudo lines from auth.log, secure and
// journalctl short output; unknown lines yield ok=false. A leading timestamp,
// when recognized, is recorded on the event.
func ParseAuthLine(line string) (AuthEvent, bool) {
	e, ok := parseAuthMessage(line)
	if ok {
		e.Time, e.TimeYearless = parseAuthTime(line)
	}
	return e, ok
}

func parseAuthMessage(line string) (AuthEvent, bool) {
	if m := reFailedPass.FindStringSubmatch(line); m != nil {
		return AuthEvent{Kind: AuthFailedPassword, User: m[1], IP: m[2]}, true
	}
	if m := reInvalidUsr.FindStringSubmatch(line); m != nil {
		return AuthEvent{Kind: AuthInvalidUser, User: m[1], IP: m[2]}, true
	}
	if m := reAccepted.FindStringSubmatch(line); m != nil {
		return AuthEvent{Kind: AuthAccepted, User: m[1], IP: m[2]}, true
	}
	if m := reSudoDeny.FindStringSubmatch(line); m != nil {
		return AuthEvent{Kind: AuthSudoDenied, User: m[1]}, true
	}
	if m := reSudoFail.FindStringSubmatch(line); m != nil {
		return AuthEvent{Kind: AuthSudoAuthFail, User: m[1]}, true
	}
	if reRootSess.MatchString(line) {
		return AuthEvent{Kind: AuthRootSession}, true
	}
	return AuthEvent{}, false
}

// ParseAuthLog parses a whole syslog-style buffer, skipping garbage.
// Year-less syslog stamps are assumed to be in log order: when the month goes
// backwards (Dec -> Jan) the year is advanced so ordering stays correct
// across a year boundary within one buffer.
func ParseAuthLog(content string) []AuthEvent {
	var out []AuthEvent
	yearOffset := 0
	prevMonth := time.Month(0)
	for _, line := range strings.Split(content, "\n") {
		e, ok := ParseAuthLine(strings.TrimRight(line, "\r"))
		if !ok {
			continue
		}
		if e.TimeYearless {
			if e.Time.Month() < prevMonth {
				yearOffset++
			}
			prevMonth = e.Time.Month()
			e.Time = e.Time.AddDate(yearOffset, 0, 0)
		}
		out = append(out, e)
	}
	return out
}

// Absolute timestamp layouts seen at the start of auth lines: rsyslog
// RFC 3339 (high-precision default on newer distributions), journalctl
// -o short-iso, and macOS "log show --style syslog". Fractional seconds are
// accepted by time.Parse without being named in the layout.
var absoluteAuthLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05-0700",
	"2006-01-02 15:04:05-0700",
}

// parseAuthTime reads the timestamp that starts a log line. It returns the
// zero time when none is recognized; yearless reports a classic syslog stamp.
func parseAuthTime(line string) (t time.Time, yearless bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return time.Time{}, false
	}
	candidates := []string{fields[0]}
	if len(fields) > 1 {
		candidates = append(candidates, fields[0]+" "+fields[1])
	}
	for _, c := range candidates {
		for _, layout := range absoluteAuthLayouts {
			if ts, err := time.Parse(layout, c); err == nil {
				return ts, false
			}
		}
	}
	if len(line) >= len(time.Stamp) {
		if ts, err := time.Parse(time.Stamp, line[:len(time.Stamp)]); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

// ipStat aggregates failed activity per source address.
type ipStat struct {
	IP     string
	Count  int
	Users  []string
	Accept string // user of an accepted login from this IP, if any
}

// authStamp is an event time plus whether it came from a year-less stamp;
// stamps are only ordered against stamps of the same kind.
type authStamp struct {
	at       time.Time
	yearless bool
}

// acceptStamp is one timed accepted login.
type acceptStamp struct {
	user string
	authStamp
}

// AuthSummary aggregates parsed events into reportable statistics.
type AuthSummary struct {
	failed       map[string]int
	users        map[string]map[string]bool
	accepted     map[string]string
	failTimes    map[string][]authStamp   // timed failures per IP
	acceptTimes  map[string][]acceptStamp // timed accepted logins per IP
	sudoDenied   int
	sudoAuthFail int
	rootSessions int
}

// SummarizeAuth folds events into the summary structure.
func SummarizeAuth(events []AuthEvent) *AuthSummary {
	s := &AuthSummary{
		failed:      map[string]int{},
		users:       map[string]map[string]bool{},
		accepted:    map[string]string{},
		failTimes:   map[string][]authStamp{},
		acceptTimes: map[string][]acceptStamp{},
	}
	for _, e := range events {
		switch e.Kind {
		case AuthFailedPassword, AuthInvalidUser:
			if e.IP == "" || !validIP(e.IP) {
				continue
			}
			s.failed[e.IP]++
			if s.users[e.IP] == nil {
				s.users[e.IP] = map[string]bool{}
			}
			s.users[e.IP][e.User] = true
			if !e.Time.IsZero() {
				s.failTimes[e.IP] = append(s.failTimes[e.IP], authStamp{e.Time, e.TimeYearless})
			}
		case AuthAccepted:
			if e.IP == "" || !validIP(e.IP) {
				continue
			}
			if _, seen := s.accepted[e.IP]; !seen {
				s.accepted[e.IP] = e.User
			}
			if !e.Time.IsZero() {
				s.acceptTimes[e.IP] = append(s.acceptTimes[e.IP], acceptStamp{e.User, authStamp{e.Time, e.TimeYearless}})
			}
		case AuthSudoDenied:
			s.sudoDenied++
		case AuthSudoAuthFail:
			s.sudoAuthFail++
		case AuthRootSession:
			s.rootSessions++
		}
	}
	return s
}

func validIP(s string) bool { return net.ParseIP(s) != nil }

// Suspects lists source IPs whose failure counts reach medAt; those at
// highAt sort first (desc by count).
func (s *AuthSummary) Suspects(highAt, medAt int) []ipStat {
	var out []ipStat
	for ip, n := range s.failed {
		if n >= medAt {
			st := ipStat{IP: ip, Count: n}
			for u := range s.users[ip] {
				st.Users = append(st.Users, u)
			}
			sort.Strings(st.Users)
			if u, ok := s.accepted[ip]; ok {
				st.Accept = u
			}
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		hi, hj := out[i].Count >= highAt, out[j].Count >= highAt
		if hi != hj {
			return hi
		}
		return out[i].Count > out[j].Count
	})
	return out
}

// SuccessAfterFailures lists IPs with an accepted login strictly later than
// at least one failed attempt from the same IP — the
// possible-successful-brute-force signal. Order is decided from event
// timestamps only: events without a recognizable timestamp, or whose stamps
// cannot be compared (year-less versus absolute), never establish the
// sequence. Count is the number of timed failures before the reported
// accepted login (the earliest qualifying one; across stamp kinds the first
// in input order wins), and Accept is that login's user.
func (s *AuthSummary) SuccessAfterFailures() []ipStat {
	var out []ipStat
	for ip, accepts := range s.acceptTimes {
		fails := s.failTimes[ip]
		var best *acceptStamp
		bestCount := 0
		for i := range accepts {
			a := &accepts[i]
			if best != nil && (a.yearless != best.yearless || !a.at.Before(best.at)) {
				continue
			}
			n := 0
			for _, f := range fails {
				if f.yearless == a.yearless && f.at.Before(a.at) {
					n++
				}
			}
			if n > 0 {
				best, bestCount = a, n
			}
		}
		if best == nil {
			continue
		}
		st := ipStat{IP: ip, Count: bestCount, Accept: best.user}
		for uu := range s.users[ip] {
			st.Users = append(st.Users, uu)
		}
		sort.Strings(st.Users)
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// Thresholds per spec: >=20 HIGH, >=5 MEDIUM.
const (
	bruteForceHighAt = 20
	bruteForceMedAt  = 5
	maxListedUsers   = 8
)

// BuildAuthFindings turns aggregated stats into report findings. sourceLog
// names where the parsed records live (log file paths or the log query) and
// is stamped on every finding as its source locator.
func BuildAuthFindings(s *AuthSummary, sourceLog string) []core.Finding {
	findings := make([]core.Finding, 0)

	for _, st := range s.SuccessAfterFailures() {
		risk := core.RiskMedium
		confidence := 65
		if st.Count >= bruteForceHighAt {
			risk = core.RiskHigh
			confidence = 75
		}
		f := core.NewFinding(moduleName, risk,
			"Successful login after failed attempts from same IP",
			fmt.Sprintf("%s had %d failure(s) then authenticated as %q; this sequence does not by itself establish account compromise.",
				st.IP, st.Count, st.Accept))
		f.EvidenceClass = core.EvidenceForensicTrace
		f.Confidence = confidence
		f.MitreID = "T1110"
		f.Details = map[string]any{
			"ip": st.IP, "failures": st.Count, "accepted_user": st.Accept,
			"attempted_users": limitUsers(s.users[st.IP]),
		}
		f.Remediation = "Preserve the authentication records and verify the account, source, timing, and expected user activity before response action."
		findings = append(findings, f)
	}

	for _, st := range s.Suspects(bruteForceHighAt, bruteForceMedAt) {
		risk := core.RiskMedium
		if st.Count >= bruteForceHighAt {
			risk = core.RiskHigh
		}
		// Failed attempts alone show that someone tried, not that access was
		// gained; internet-facing SSH sees this constantly. This matches the
		// Windows 4625 classification. A later success from the same IP is the
		// separate, stronger "Successful login after failed attempts" trace.
		f := core.NewFinding(moduleName, risk,
			fmt.Sprintf("Repeated failed authentication from %s", st.IP),
			fmt.Sprintf("%d failed authentication attempt(s) from this address were logged. "+
				"Failures alone do not show that any attempt succeeded.", st.Count))
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 80
		f.MitreID = "T1110"
		f.Details = map[string]any{
			"ip": st.IP, "failures": st.Count, "attempted_users": st.Users,
		}
		f.Remediation = "Verify the source and targeted accounts, preserve authentication evidence, and review existing access controls before response action."
		findings = append(findings, f)
	}

	violations := s.sudoDenied + s.sudoAuthFail
	if violations > 0 {
		f := core.NewFinding(moduleName, core.RiskMedium,
			fmt.Sprintf("sudo policy violations: %d event(s)", violations),
			fmt.Sprintf("%d NOT-in-sudoers denial(s), %d authentication failure(s).",
				s.sudoDenied, s.sudoAuthFail))
		f.EvidenceClass = core.EvidenceForensicTrace
		f.Confidence = 75
		f.MitreID = "T1548.003"
		f.Details = map[string]any{
			"not_in_sudoers": s.sudoDenied, "auth_failures": s.sudoAuthFail}
		findings = append(findings, f)
	}

	if s.rootSessions > 0 {
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("Privileged sessions opened: %d", s.rootSessions),
			"Count of 'session opened for user root' events in window.")
		f.Confidence = 100
		f.Details = map[string]any{"count": s.rootSessions}
		findings = append(findings, f)
	}

	if sourceLog != "" {
		for i := range findings {
			if findings[i].Details == nil {
				findings[i].Details = map[string]any{}
			}
			findings[i].Details[core.LocatorSourceLog] = sourceLog
		}
	}
	return findings
}

func limitUsers(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for u := range m {
		out = append(out, u)
	}
	sort.Strings(out)
	if len(out) > maxListedUsers {
		out = append(out[:maxListedUsers], fmt.Sprintf("(+%d more)", len(out)-maxListedUsers))
	}
	return out
}
