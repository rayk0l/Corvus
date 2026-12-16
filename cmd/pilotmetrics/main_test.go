package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
)

func pilotReport(host string, verdict core.Verdict) report.Report {
	r := report.New("3.3.0", "windows", host)
	r.GOARCH = "amd64"
	r.BuildCommit = strings.Repeat("a", 40)
	r.Profile = "standard"
	r.Privilege = "elevated"
	r.Complete = true
	r.Duration = 60
	r.Verdict = verdict
	r.ContentPack.SignatureRequired = true
	r.ContentPack.SignatureValid = true
	r.ContentPack.IntegrityValid = true
	r.ContentPack.ManifestSHA256 = strings.Repeat("b", 64)
	return *r
}

func TestCleanAggregateRedactsRawEvidenceAndRequiresThreeDevices(t *testing.T) {
	reports := []report.Report{
		pilotReport("secret-host-1", core.VerdictNoIndicators),
		pilotReport("secret-host-2", core.VerdictNoIndicators),
		pilotReport("secret-host-3", core.VerdictNoIndicators),
	}
	finding := core.NewFinding("test", core.RiskInfo, "SECRET-COMMAND", "SECRET-PATH")
	reports[0].Findings = []core.Finding{finding}
	a, err := aggregate(reports, "clean")
	if err != nil || !a.AcceptancePassed || a.DistinctDevices != 3 {
		t.Fatalf("clean aggregate = %+v, %v", a, err)
	}
	encoded, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-host", "SECRET-COMMAND", "SECRET-PATH"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("aggregate leaked %s", secret)
		}
	}
	reports[1].Verdict = core.VerdictSuspiciousActivity
	a, err = aggregate(reports, "clean")
	if err != nil || a.AcceptancePassed {
		t.Fatalf("suspicious clean device passed: %+v, %v", a, err)
	}
	reports[1].Verdict = core.VerdictInconclusive
	reports[1].Complete = false
	reports[1].ScanScope.Hives.Unavailable = 1
	a, err = aggregate(reports, "clean")
	if err != nil || !a.AcceptancePassed || a.Incomplete != 1 || a.HivesUnavailable != 1 {
		t.Fatalf("visible incomplete scan failed acceptance: %+v, %v", a, err)
	}
}

func TestFullSchema34ReportsUseTwoHourGate(t *testing.T) {
	reports := []report.Report{
		pilotReport("one", core.VerdictNoIndicators),
		pilotReport("two", core.VerdictNoIndicators),
		pilotReport("three", core.VerdictLimitedVisibility),
	}
	for i := range reports {
		reports[i].Profile = "full"
		reports[i].SchemaVersion = "3.4"
	}
	reports[2].Complete = false
	reports[2].Duration = 90 * 60
	a, err := aggregate(reports, "clean")
	if err != nil || !a.AcceptancePassed {
		t.Fatalf("90-minute full scan rejected: %+v %v", a, err)
	}
	reports[2].Duration = 2*60*60 + 1
	a, err = aggregate(reports, "clean")
	if err != nil || a.AcceptancePassed {
		t.Fatalf("over-time full scan accepted: %+v %v", a, err)
	}
}
