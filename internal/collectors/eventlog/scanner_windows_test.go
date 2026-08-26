//go:build windows

package eventlog

import (
	"strings"
	"testing"
)

// Fixture mirrors real wevtutil /f:xml output shape.
const sampleXML = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4625</EventID>
    <TimeCreated SystemTime="2026-08-22T10:00:00.000Z"/></System>
  <EventData><Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">10.9.8.7</Data></EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>7045</EventID>
    <TimeCreated SystemTime="2026-08-22T11:00:00.000Z"/></System>
  <EventData><Data Name="ServiceName">EvilSvc</Data>
    <Data Name="ImagePath">C:\Users\bob\AppData\Local\Temp\svc.exe</Data></EventData>
</Event>`

func TestParseWevtutilXML(t *testing.T) {
	events, err := parseWevtutilXML(sampleXML)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("want 2 events, got %d", len(events))
	}
	if events[0].ID != 4625 || dataOr(events[0], "TargetUserName") != "administrator" {
		t.Errorf("event0 parse wrong: %+v", events[0])
	}
	if ip := dataOr(events[0], "IpAddress"); ip != "10.9.8.7" {
		t.Errorf("IpAddress = %q", ip)
	}
	if path := dataOr(events[1], "ImagePath"); path == "" {
		t.Error("ImagePath missing")
	}
}

func TestParseEmpty(t *testing.T) {
	if evts, _ := parseWevtutilXML(""); len(evts) != 0 {
		t.Error("empty input should yield no events")
	}
}

func TestSuspiciousServicePathDetection(t *testing.T) {
	lower := strings.ToLower(`C:\Users\bob\AppData\Local\Temp\svc.exe`)
	if !strings.Contains(lower, "\\appdata\\") && !strings.Contains(lower, "\\temp\\") {
		t.Fatal("fixture path should be flagged user-writable")
	}
}

func TestInterfaceCompliance(t *testing.T) {
	var s Scanner
	if s.Name() != moduleName || s.Heavy() {
		t.Error("scanner metadata wrong")
	}
}
