package core

import "testing"

func TestAssessNeverCallsIncompleteScanClean(t *testing.T) {
	got := Assess([]Result{{Scanner: "a", Required: true, Status: StatusFailed}}, true, false)
	if got.Verdict != VerdictInconclusive || got.Complete || got.Coverage != 0 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessEvidenceWinsOverIncompleteCoverage(t *testing.T) {
	critical := NewFinding("a", RiskCritical, "known malware", "hash match")
	critical.Confidence = 98
	got := Assess([]Result{
		{Scanner: "a", Required: true, Status: StatusSuccess, Findings: []Finding{critical}},
		{Scanner: "b", Required: true, Status: StatusFailed},
	}, true, false)
	if got.Verdict != VerdictCompromised || got.Complete || got.Coverage != 50 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestAssessExcludesUnsupportedCollectorsFromCoverage(t *testing.T) {
	got := Assess([]Result{
		{Scanner: "supported", Required: true, Status: StatusSuccess},
		{Scanner: "unsupported", Required: true, Status: StatusUnsupported},
	}, true, false)
	if got.Verdict != VerdictClean || !got.Complete || got.Coverage != 100 {
		t.Fatalf("unexpected assessment: %+v", got)
	}
}

func TestModuleSupportedMatchesCollectorPlatforms(t *testing.T) {
	tests := []struct {
		name   string
		module string
		goos   string
		want   bool
	}{
		{name: "amcache on windows", module: "amcache_scanner", goos: "windows", want: true},
		{name: "amcache on linux", module: "amcache_scanner", goos: "linux", want: false},
		{name: "dns on windows", module: "dns_scanner", goos: "windows", want: true},
		{name: "dns on linux", module: "dns_scanner", goos: "linux", want: false},
		{name: "prefetch on windows", module: "prefetch_scanner", goos: "windows", want: true},
		{name: "prefetch on darwin", module: "prefetch_scanner", goos: "darwin", want: false},
		{name: "scheduled tasks on windows", module: "scheduled_task_scanner", goos: "windows", want: true},
		{name: "scheduled tasks on linux", module: "scheduled_task_scanner", goos: "linux", want: false},
		{name: "certificate store on unix", module: "certificate_store_scanner", goos: "freebsd", want: true},
		{name: "certificate store on plan9", module: "certificate_store_scanner", goos: "plan9", want: false},
		{name: "credentials on darwin", module: "credential_scanner", goos: "darwin", want: true},
		{name: "credentials on freebsd", module: "credential_scanner", goos: "freebsd", want: false},
		{name: "event log on linux", module: "eventlog_scanner", goos: "linux", want: true},
		{name: "event log on freebsd", module: "eventlog_scanner", goos: "freebsd", want: false},
		{name: "persistence on darwin", module: "persistence_scanner", goos: "darwin", want: true},
		{name: "persistence on plan9", module: "persistence_scanner", goos: "plan9", want: false},
		{name: "security config on linux", module: "security_config_scanner", goos: "linux", want: true},
		{name: "security config on freebsd", module: "security_config_scanner", goos: "freebsd", want: false},
		{name: "services on windows", module: "service_scanner", goos: "windows", want: true},
		{name: "services on plan9", module: "service_scanner", goos: "plan9", want: false},
		{name: "usb on darwin", module: "usb_scanner", goos: "darwin", want: true},
		{name: "usb on freebsd", module: "usb_scanner", goos: "freebsd", want: false},
		{name: "memory on linux", module: "memory_scanner", goos: "linux", want: true},
		{name: "memory on darwin", module: "memory_scanner", goos: "darwin", want: false},
		{name: "vulnerability on windows", module: "vulnerability_scanner", goos: "windows", want: true},
		{name: "vulnerability on darwin", module: "vulnerability_scanner", goos: "darwin", want: false},
		{name: "portable scanner", module: "hosts_scanner", goos: "plan9", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ModuleSupported(tt.module, tt.goos); got != tt.want {
				t.Fatalf("ModuleSupported(%q, %q)=%t, want %t", tt.module, tt.goos, got, tt.want)
			}
		})
	}
}

func TestProfilesExcludeVulnerabilityScanner(t *testing.T) {
	for _, profile := range []Profile{ProfileQuick, ProfileStandard, ProfileDeep} {
		if profile.ModuleSet()["vulnerability_scanner"] {
			t.Fatalf("%s unexpectedly enables vulnerability scanner", profile)
		}
	}
}
