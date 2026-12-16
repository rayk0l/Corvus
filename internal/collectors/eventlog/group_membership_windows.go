//go:build windows

package eventlog

import (
	"fmt"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

func groupMemberAddedFinding(event evt) core.Finding {
	memberName := dataOr(event, "MemberName")
	if memberName == "-" {
		memberName = ""
	}
	memberSID := dataOr(event, "MemberSid")
	member := memberName
	if member == "" {
		member = memberSID
	}
	if member == "" {
		member = "unresolved account"
	}
	groupName := dataOr(event, "TargetUserName")
	groupSID := dataOr(event, "TargetSid")
	group := groupName
	if group == "" || group == "-" {
		group = groupSID
	}
	if group == "" {
		group = "local security group"
	}
	risk := core.RiskInfo
	if strings.EqualFold(groupSID, "S-1-5-32-544") || strings.EqualFold(groupName, "Administrators") {
		risk = core.RiskMedium
	}
	f := mkF(risk,
		fmt.Sprintf("Local group membership addition recorded: %s", group),
		"Security 4732 records a member added to a local security group. The event alone does not establish whether the change was unauthorized.",
		"", map[string]any{
			"event_id": 4732, "source_channel": "Security", "member": member,
			"member_sid": memberSID, "member_name": memberName,
			"group": group, "group_sid": groupSID, "when": event.Time,
		})
	f.Kind = "eventlog.group_member_added"
	f.EvidenceClass = core.EvidenceContext
	f.Confidence = 95
	if event.RecordID != 0 {
		f.RawObservationID = fmt.Sprintf("Security:4732:%d", event.RecordID)
	}
	f.Remediation = "Verify the member SID, actor, and change authorization; preserve the event if unexpected."
	return f
}
