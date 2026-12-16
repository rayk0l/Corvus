//go:build windows

package eventlog

import (
	"strings"
	"testing"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

func TestGroupMemberSIDUsedWhenNameUnavailable(t *testing.T) {
	event := evt{ID: 4732, Time: "2026-11-18T09:00:00Z", RecordID: 31, Data: map[string]string{
		"MemberName": "-", "MemberSid": "S-1-5-21-1-2-3-1001",
		"TargetUserName": "Administrators", "TargetSid": "S-1-5-32-544",
	}}
	f := groupMemberAddedFinding(event)
	if f.Kind != "eventlog.group_member_added" || f.EvidenceClass != core.EvidenceContext ||
		f.Risk != core.RiskMedium || f.Details["member"] != "S-1-5-21-1-2-3-1001" ||
		f.RawObservationID != "Security:4732:31" || f.ObservedAt == nil ||
		f.ObservedAt.UTC().Format(time.RFC3339) != "2026-11-18T09:00:00Z" {
		t.Fatalf("group finding=%+v", f)
	}
	if strings.Contains(strings.ToLower(f.Title+f.Description), "unknown member") || f.MitreID != "" ||
		core.Assess([]core.Result{{Findings: []core.Finding{f}}}, true, false).Verdict != core.VerdictNoIndicators {
		t.Fatalf("group change was overstated: %+v", f)
	}
}

func TestOrdinaryGroupChangeAndLogClearRemainReviewObservations(t *testing.T) {
	group := groupMemberAddedFinding(evt{ID: 4732, Data: map[string]string{
		"MemberName": "CN=Operator", "TargetUserName": "Print Operators", "TargetSid": "S-1-5-32-550",
	}})
	if group.EvidenceClass != core.EvidenceContext || group.Risk != core.RiskInfo {
		t.Fatalf("ordinary group change=%+v", group)
	}
	clear := systemLogClearFinding(evt{ID: 104, Time: "2026-11-18T10:00:00Z", RecordID: 70})
	if clear.EvidenceClass != core.EvidenceAnomaly || clear.Risk != core.RiskMedium || clear.MitreID != "" ||
		clear.ObservedAt == nil || clear.RawObservationID != "System:104:70" {
		t.Fatalf("log clear semantics=%+v", clear)
	}
	if core.Assess([]core.Result{{Findings: []core.Finding{group, clear}}}, true, false).Verdict != core.VerdictNoIndicators {
		t.Fatal("supporting event observations changed threat verdict")
	}
}
