//go:build windows

// Package eventlog implements the Windows Event Log collector.
//
// Port of legacy-python/src/scanners/eventlog_scanner.py: wevtutil XML
// queries with UTF-8 + errors=replace decoding (Sprint 7 fix), 7-day
// window, and the same risk thresholds. Requires Administrator for the
// Security log; degrades gracefully otherwise.
package eventlog

import (
	"context"
	"encoding/xml"
	"fmt"
	"os/exec"
	"strings"
)

type evt struct {
	ID     int
	Time   string
	Data   map[string]string
	RawXML string
}

type xmlEvent struct {
	EventID int    `xml:"System>EventID"`
	Time    string `xml:"System>TimeCreated>SystemTime"`
	Data    []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// queryEvents runs one wevtutil query for the given event IDs.
func queryEvents(ctx context.Context, logName string, ids []int, max int) ([]evt, error) {
	idFilter := make([]string, 0, len(ids))
	for _, id := range ids {
		idFilter = append(idFilter, fmt.Sprintf("EventID=%d", id))
	}
	query := fmt.Sprintf("*[System[(%s) and TimeCreated[timediff(@SystemTime) <= %d]]]",
		strings.Join(idFilter, " or "), timeWindowMS)

	cmdArgs := []string{
		"qe", logName, "/q:" + query,
		"/f:xml", fmt.Sprintf("/c:%d", max), "/rd:true",
	}
	out, err := exec.CommandContext(ctx, "wevtutil", cmdArgs...).Output()
	if err != nil {
		return nil, err // access denied / missing log — caller degrades
	}
	return parseWevtutilXML(string(out))
}

// parseWevtutilXML parses concatenated <Event> XML documents.
func parseWevtutilXML(content string) ([]evt, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, nil
	}
	wrapped := "<Events>" + content + "</Events>"
	var root struct {
		Events []xmlEvent `xml:"Event"`
	}
	if err := xml.Unmarshal([]byte(wrapped), &root); err != nil {
		return nil, err
	}
	events := make([]evt, 0, len(root.Events))
	for _, e := range root.Events {
		m := make(map[string]string, len(e.Data))
		for _, d := range e.Data {
			m[d.Name] = strings.TrimSpace(d.Value)
		}
		events = append(events, evt{ID: e.EventID, Time: e.Time, Data: m})
	}
	return events, nil
}

// dataOr fetches an EventData field with a fallback key set.
func dataOr(e evt, keys ...string) string {
	for _, k := range keys {
		if v := e.Data[k]; v != "" {
			return v
		}
	}
	return ""
}

// runWevtutil runs a raw wevtutil command (log config checks).
func runWevtutil(ctx context.Context, args ...string) string {
	out, err := exec.CommandContext(ctx, "wevtutil", args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
