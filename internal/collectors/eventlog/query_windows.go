//go:build windows

// Package eventlog implements the Windows Event Log collector.
//
// Port of legacy-python/src/scanners/eventlog_scanner.py: wevtutil XML
// queries, 7-day window, and the same risk thresholds. Requires
// Administrator for the Security log; degrades gracefully otherwise.
package eventlog

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rayk0l/corvus/internal/collectorutil"
)

type evt struct {
	ID       int
	Time     string
	RecordID uint64
	Data     map[string]string
	RawXML   string
}

type xmlEvent struct {
	EventID     int    `xml:"System>EventID"`
	RecordID    uint64 `xml:"System>EventRecordID"`
	TimeCreated struct {
		SystemTime string `xml:"SystemTime,attr"`
	} `xml:"System>TimeCreated"`
	Data []struct {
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
		"/f:xml", fmt.Sprintf("/c:%d", max), "/rd:true", "/uni:true",
	}
	queryCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := collectorutil.SystemCommand(queryCtx, "wevtutil.exe", cmdArgs...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	const maxEventOutput = 64 * 1024 * 1024
	out, readErr := io.ReadAll(io.LimitReader(pipe, maxEventOutput+1))
	if len(out) > maxEventOutput {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, fmt.Errorf("wevtutil output exceeds %d MiB for %s", maxEventOutput/(1024*1024), logName)
	}
	err = cmd.Wait()
	if queryCtx.Err() != nil {
		return nil, queryCtx.Err()
	}
	if readErr != nil {
		return nil, readErr
	}
	if err != nil {
		return nil, err // access denied / missing log / timeout — caller degrades
	}
	content, err := decodeWevtutilOutput(out)
	if err != nil {
		return nil, err
	}
	return parseWevtutilXML(content)
}

// /uni:true requests Unicode output. Decode its UTF-16 BOM explicitly
// rather than treating console-code-page bytes as UTF-8. Malformed output
// remains a coverage error instead of silently changing event evidence.
func decodeWevtutilOutput(out []byte) (string, error) {
	if len(out) == 0 {
		return "", nil
	}
	if len(out) >= 2 && (out[0] == 0xff && out[1] == 0xfe ||
		out[0] == 0xfe && out[1] == 0xff) {
		payload := out[2:]
		if len(payload)%2 != 0 {
			return "", errors.New("wevtutil Unicode output has an odd byte count")
		}
		var order binary.ByteOrder = binary.LittleEndian
		if out[0] == 0xfe {
			order = binary.BigEndian
		}
		units := make([]uint16, len(payload)/2)
		for i := range units {
			units[i] = order.Uint16(payload[i*2:])
			if units[i] >= 0xd800 && units[i] <= 0xdbff {
				if i+1 >= len(units) || order.Uint16(payload[(i+1)*2:]) < 0xdc00 ||
					order.Uint16(payload[(i+1)*2:]) > 0xdfff {
					return "", errors.New("wevtutil Unicode output has an unpaired surrogate")
				}
			} else if units[i] >= 0xdc00 && units[i] <= 0xdfff &&
				(i == 0 || units[i-1] < 0xd800 || units[i-1] > 0xdbff) {
				return "", errors.New("wevtutil Unicode output has an unpaired surrogate")
			}
		}
		return string(utf16.Decode(units)), nil
	}
	if utf8.Valid(out) {
		return string(out), nil
	}
	return "", errors.New("wevtutil output is neither BOM-marked Unicode nor valid UTF-8")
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
			if d.Name == "ScriptBlockText" {
				m[d.Name] = d.Value // 4104 fragments must retain boundary whitespace.
			} else {
				m[d.Name] = strings.TrimSpace(d.Value)
			}
		}
		events = append(events, evt{ID: e.EventID, Time: e.TimeCreated.SystemTime, RecordID: e.RecordID, Data: m})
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
	out, err := collectorutil.SystemCommand(ctx, "wevtutil.exe", args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// listEventChannels discovers optional registered providers without inferring
// their availability from localized error messages or executable presence.
func listEventChannels(ctx context.Context) (string, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := collectorutil.SystemCommand(queryCtx, "wevtutil.exe", "el").Output()
	if queryCtx.Err() != nil {
		return "", queryCtx.Err()
	}
	if err != nil {
		return "", err
	}
	if len(out) > 4*1024*1024 {
		return "", errors.New("event channel inventory exceeds 4 MiB")
	}
	return string(out), nil
}

func eventChannelListed(list, channel string) bool {
	for _, line := range strings.Split(list, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), channel) {
			return true
		}
	}
	return false
}
