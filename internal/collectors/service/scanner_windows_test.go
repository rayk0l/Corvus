//go:build windows

package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/pathguard"
	"github.com/rayk0l/corvus/internal/wintrust"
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

func withServiceRows(t *testing.T, rows string) {
	t.Helper()
	original := queryWindowsServices
	queryWindowsServices = func(context.Context) ([]byte, error) {
		return []byte(`"Name","DisplayName","PathName","StartMode","State"` + "\n" + rows), nil
	}
	t.Cleanup(func() { queryWindowsServices = original })
}

func TestNetworkServiceBinaryIsNeverVerified(t *testing.T) {
	withServiceRows(t, `"RemoteSvc","Remote Service","\\corvus-test-host.invalid\users\svc.exe","Auto","Running"
"DavSvc","Dav Service","""\\corvus-test-host.invalid@SSL\DavWWWRoot\temp\svc.exe"" -run","Auto","Running"
`)
	original := checkServiceSignature
	checkServiceSignature = func(p string) wintrust.Result {
		t.Fatalf("network service binary reached signature verification: %s", p)
		return wintrust.Result{}
	}
	t.Cleanup(func() { checkServiceSignature = original })

	findings, err := New().Scan(context.Background(), &core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("findings=%+v; want one per network service", findings)
	}
	for _, f := range findings {
		if f.Details["binary_path_access"] != pathguard.ReasonNetworkPath {
			t.Errorf("finding %q binary_path_access=%v", f.Title, f.Details["binary_path_access"])
		}
		if _, claimed := f.Details["signed"]; claimed {
			t.Errorf("finding %q claims a signature state for an unopened file", f.Title)
		}
		if f.Risk != core.RiskMedium || strings.Contains(f.Description, "UNSIGNED") {
			t.Errorf("finding %q overstates an unverified path: risk=%v %q", f.Title, f.Risk, f.Description)
		}
	}
}

func TestLocalUserPathServiceStillVerified(t *testing.T) {
	withServiceRows(t, `"LocalSvc","Local Service","C:\Users\Public\svc.exe","Auto","Running"
"SystemSvc","System Service","C:\Windows\System32\svchost.exe -k netsvcs","Auto","Running"
`)
	original := checkServiceSignature
	var verified []string
	checkServiceSignature = func(p string) wintrust.Result {
		verified = append(verified, p)
		return wintrust.Result{}
	}
	t.Cleanup(func() { checkServiceSignature = original })

	findings, err := New().Scan(context.Background(), &core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) != 1 || verified[0] != `C:\Users\Public\svc.exe` {
		t.Fatalf("verified=%v; want only the local user-path binary", verified)
	}
	if len(findings) != 1 || findings[0].Risk != core.RiskHigh {
		t.Fatalf("findings=%+v; want one HIGH unsigned user-path service", findings)
	}
	if _, annotated := findings[0].Details["binary_path_access"]; annotated {
		t.Fatal("local service path must not carry a not-accessed annotation")
	}
}
