//go:build windows

package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestParseServicesCSVHandlesQuotedCommas(t *testing.T) {
	input := `"Name","DisplayName","PathName","StartMode","State"
"AcmeSvc","Acme, Endpoint Service","""C:\Program Files\Acme\agent.exe"" --service","Auto","Running"
`
	services, failures := parseServicesCSV(input)
	if failures != 0 {
		t.Fatalf("parse failures=%d", failures)
	}
	if len(services) != 1 {
		t.Fatalf("services = %+v", services)
	}
	got := services[0]
	if got.Name != "AcmeSvc" || got.DisplayName != "Acme, Endpoint Service" || got.PathName != `"C:\Program Files\Acme\agent.exe" --service` || got.StartMode != "Auto" || got.State != "Running" {
		t.Fatalf("service = %+v", got)
	}
}

func TestParseServicesCSVSkipsMalformedAndTruncatedRows(t *testing.T) {
	input := `"Name","DisplayName","PathName","StartMode","State"
"short","only","three"
"broken","unterminated
`
	services, failures := parseServicesCSV(input)
	if len(services) != 0 || failures != 2 {
		t.Fatalf("malformed rows produced services: %+v", services)
	}
}

func TestServiceScanReturnsCommandFailure(t *testing.T) {
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) { return nil, errors.New("CIM unavailable") }
	t.Cleanup(func() { queryWindowsServices = original })

	findings, err := New().Scan(context.Background(), &core.Config{})
	if err == nil || len(findings) != 0 || !strings.Contains(err.Error(), "CIM unavailable") {
		t.Fatalf("findings=%v err=%v", findings, err)
	}
}

func TestServiceScanReportsMalformedRowsAsPartialCoverage(t *testing.T) {
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) {
		return []byte(`"Name","DisplayName","PathName","StartMode","State"
"SafeSvc","Safe Service","C:\Windows\System32\svchost.exe -k safe","Auto","Running"
"short","only","three"
`), nil
	}
	t.Cleanup(func() { queryWindowsServices = original })

	findings, err := New().Scan(context.Background(), &core.Config{})
	if len(findings) != 0 || err == nil || !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("findings=%v err=%v", findings, err)
	}
}

func TestSuspiciousServiceRemediationIsNonDestructive(t *testing.T) {
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) {
		return []byte(`"Name","DisplayName","PathName","StartMode","State"
"OddSvc","Odd Service","C:\Users\Public\agent.exe -enc QUJDREVGR0hJSktMTQ==","Auto","Running"
`), nil
	}
	t.Cleanup(func() { queryWindowsServices = original })

	findings, err := New().Scan(context.Background(), &core.Config{})
	if err != nil || len(findings) == 0 {
		t.Fatalf("findings=%v err=%v", findings, err)
	}
	for _, finding := range findings {
		if finding.EvidenceClass != core.EvidenceAnomaly {
			t.Errorf("class=%s want ANOMALY", finding.EvidenceClass)
		}
		text := strings.ToLower(finding.Remediation)
		if strings.Contains(text, "delete") || strings.Contains(text, "stop") {
			t.Errorf("destructive remediation: %s", finding.Remediation)
		}
	}
}

func TestServiceNameAndProtectedPathDoNotHideCommandPattern(t *testing.T) {
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) {
		return []byte(`"Name","DisplayName","PathName","StartMode","State"
"SafeLooking","Windows Defender Helper","C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc QUJDREVGR0hJSktMTQ==","Auto","Running"
"Routine","Windows Defender Service","C:\Windows\System32\svchost.exe -k netsvcs","Auto","Running"
`), nil
	}
	t.Cleanup(func() { queryWindowsServices = original })
	findings, err := New().Scan(context.Background(), &core.Config{})
	if err != nil || len(findings) != 1 || findings[0].EvidenceClass != core.EvidenceAnomaly {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
}

func TestServiceCommandSecretRequiresOptIn(t *testing.T) {
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) {
		return []byte(`"Name","DisplayName","PathName","StartMode","State"
"SecretSvc","SecretSvc","C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc QUJDREVGR0hJSktMTQ== -token SECRET_TOKEN","Auto","Running"
`), nil
	}
	t.Cleanup(func() { queryWindowsServices = original })
	findings, err := New().Scan(context.Background(), &core.Config{})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	if _, ok := findings[0].Details["command_line"]; ok {
		t.Fatal("default finding includes command line")
	}
	findings, err = New().Scan(context.Background(), &core.Config{IncludeSensitive: true})
	if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Details["command_line"].(string), "SECRET_TOKEN") {
		t.Fatalf("opt-in command unavailable: %+v err=%v", findings, err)
	}
}
