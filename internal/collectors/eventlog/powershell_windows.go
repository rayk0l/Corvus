//go:build windows

package eventlog

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/powershellsyntax"
)

const maxPowerShellBlockParts = 256
const maxPowerShellBlockBytes = 2 * 1024 * 1024

type scriptBlockParts struct {
	total    int
	parts    map[int]string
	bytes    int
	invalid  bool
	latest   time.Time
	recordID uint64
}

// powerShellFindingsFromEvents reconstructs 4104 fragments by ScriptBlockId.
// It reports syntax observed in logged text, never successful execution.
func powerShellFindingsFromEvents(ctx context.Context, events []evt, includeSensitive bool, channel string) ([]core.Finding, error) {
	groups := map[string]*scriptBlockParts{}
	invalidFragments := 0
	for index, event := range events {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		id := strings.TrimSpace(dataOr(event, "ScriptBlockId"))
		part, partErr := strconv.Atoi(strings.TrimSpace(dataOr(event, "MessageNumber")))
		total, totalErr := strconv.Atoi(strings.TrimSpace(dataOr(event, "MessageTotal")))
		if partErr != nil || totalErr != nil || part < 1 || total < 1 || part > total || total > maxPowerShellBlockParts || (id == "" && total > 1) {
			invalidFragments++
			continue
		}
		if id == "" {
			id = fmt.Sprintf("event:%d:%d", event.RecordID, index)
		}
		group := groups[id]
		if group == nil {
			group = &scriptBlockParts{total: total, parts: map[int]string{}}
			groups[id] = group
		}
		if group.total != total {
			group.invalid = true
			continue
		}
		text := dataOr(event, "ScriptBlockText")
		if prior, present := group.parts[part]; present {
			if prior != text {
				group.invalid = true
			}
			continue
		}
		group.bytes += len(text)
		if group.bytes > maxPowerShellBlockBytes {
			group.invalid = true
			continue
		}
		group.parts[part] = text
		if when, err := time.Parse(time.RFC3339Nano, event.Time); err == nil && (group.latest.IsZero() || when.After(group.latest)) {
			group.latest = when
			group.recordID = event.RecordID
		}
	}

	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	invalidBlocks := 0
	counts := map[string]int{}
	matchedBlocks := 0
	var genericLatest, layeredLatest time.Time
	var genericSample string
	layeredCount := 0
	var layeredIDs []string
	var layeredRecordID uint64
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		group := groups[id]
		if group.invalid || len(group.parts) != group.total {
			invalidBlocks++
			continue
		}
		var source strings.Builder
		source.Grow(group.bytes)
		complete := true
		for part := 1; part <= group.total; part++ {
			text, exists := group.parts[part]
			if !exists {
				complete = false
				break
			}
			source.WriteString(text)
		}
		if !complete {
			invalidBlocks++
			continue
		}
		body := source.String()
		if signals := powershellsyntax.LayeredLoaderSignals(body); len(signals) > 0 {
			layeredCount++
			if len(layeredIDs) < 3 {
				layeredIDs = append(layeredIDs, id)
			}
			if group.latest.After(layeredLatest) {
				layeredLatest, layeredRecordID = group.latest, group.recordID
			}
			continue
		}
		text := powershellsyntax.ReviewText(body)
		matched := false
		for _, token := range []string{"invoke-expression", "downloadstring", "-encodedcommand", "frombase64string", "add-type", "amsiutils", "invoke-mimikatz", "net.webclient", "start-process -windowstyle hidden"} {
			if strings.Contains(text, token) {
				counts[token]++
				matched = true
			}
		}
		if matched {
			matchedBlocks++
			if group.latest.After(genericLatest) {
				genericLatest, genericSample = group.latest, body
			}
		}
	}

	var findings []core.Finding
	if layeredCount > 0 {
		f := core.NewFinding(moduleName, core.RiskMedium,
			fmt.Sprintf("Layered PowerShell loader syntax logged (%d script block(s))", layeredCount),
			"PowerShell 4104 recorded script-block text containing Base64 decoding, decryption, decompression, and dynamic script-block creation. Logging this text does not prove successful execution or malicious use.")
		f.Kind = "eventlog.powershell_layered_loader_syntax"
		f.EvidenceClass = core.EvidenceAnomaly
		f.Confidence = 85
		f.Details = map[string]any{"event_id": 4104, "source_channel": channel, "script_block_count": layeredCount, "sample_block_ids": layeredIDs,
			"signals":        []string{"base64_decode", "decryption", "decompression", "dynamic_scriptblock_creation"},
			"queried_events": len(events), "time_semantics": "most recent matched 4104 event"}
		if !layeredLatest.IsZero() {
			f.ObservedAt = &layeredLatest
		}
		if layeredRecordID != 0 {
			f.RawObservationID = fmt.Sprintf("%s:4104:%d", channel, layeredRecordID)
		}
		f.Remediation = "Preserve the event record and verify script ownership, invocation context, and related process or file evidence before response action."
		findings = append(findings, f)
	}
	if matchedBlocks > 0 {
		tokens := make([]string, 0, len(counts))
		for token := range counts {
			tokens = append(tokens, token)
		}
		sort.Strings(tokens)
		f := core.NewFinding(moduleName, core.RiskInfo,
			fmt.Sprintf("PowerShell 4104 text contains review tokens (%d script block(s))", matchedBlocks),
			fmt.Sprintf("Logged script-block text contained %s. These tokens also occur in legitimate administration; no execution outcome is inferred.", strings.Join(tokens, ", ")))
		f.Kind = "eventlog.powershell_review_tokens"
		f.EvidenceClass = core.EvidenceContext
		f.Confidence = 75
		f.Details = map[string]any{"event_id": 4104, "source_channel": channel, "matched_tokens": counts, "total_blocks": matchedBlocks,
			"queried_events": len(events), "time_semantics": "most recent matched 4104 event"}
		if !genericLatest.IsZero() {
			f.ObservedAt = &genericLatest
		}
		if includeSensitive {
			f.Details["sample"] = truncate(genericSample, 200)
		}
		f.Remediation = "Review the script-block source and correlate its event time with process and file evidence."
		findings = append(findings, f)
	}
	if invalidFragments > 0 || invalidBlocks > 0 {
		return findings, core.NewPartialCoverageError(false, "PowerShell 4104 fragments incomplete or invalid: invalid_fragments=%d incomplete_blocks=%d", invalidFragments, invalidBlocks)
	}
	return findings, nil
}
