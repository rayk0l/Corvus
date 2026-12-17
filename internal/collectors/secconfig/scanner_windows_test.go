//go:build windows

package secconfig

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestPostureDescriptionsAvoidAbsoluteImpactClaims(t *testing.T) {
	for _, description := range []string{bitLockerDisabledDescription, noShadowCopiesDescription} {
		lower := strings.ToLower(description)
		if strings.Contains(lower, "trivial") || strings.Contains(lower, "minimal") {
			t.Errorf("absolute impact wording: %s", description)
		}
	}
}

func TestPostureRemediationRequiresVerificationBeforeMutation(t *testing.T) {
	f := mk(core.RiskHigh, "Firewall disabled", "Observed state", "", 80)
	lower := strings.ToLower(f.Remediation)
	if strings.Contains(lower, "apply") || strings.Contains(lower, "enable") || strings.Contains(lower, "disable") {
		t.Fatalf("posture-only remediation recommends mutation: %s", f.Remediation)
	}
}

// fakePS makes every PowerShell call return out/err for the duration of a test.
func fakePS(t *testing.T, out string, err error) {
	t.Helper()
	prev := runPS
	runPS = func(context.Context, string) (string, error) { return out, err }
	t.Cleanup(func() { runPS = prev })
}

// Negative (the original FP): a failed shadow-copy query must not become
// "No Volume Shadow Copies found"; it is an unavailable check.
func TestVSSCommandFailureProducesNoFinding(t *testing.T) {
	for name, tc := range map[string]struct {
		out string
		err error
	}{
		"command failed":   {"", errors.New("exit status 1: Access denied")},
		"empty output":     {"", nil},
		"localized text":   {"Sorguyu karşılayan öğe bulunamadı.", nil},
		"negative garbage": {"-1", nil},
	} {
		t.Run(name, func(t *testing.T) {
			fakePS(t, tc.out, tc.err)
			var got []core.Finding
			if err := vssCheck(context.Background(), &got); err == nil {
				t.Fatal("unobservable shadow-copy state must be reported as an error")
			}
			if len(got) != 0 {
				t.Fatalf("failed query produced finding(s): %+v", got)
			}
		})
	}
}

func TestVSSZeroCountIsTheOnlyNoShadowFinding(t *testing.T) {
	fakePS(t, "0", nil)
	var got []core.Finding
	if err := vssCheck(context.Background(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "No Volume Shadow Copies found" || got[0].Description != noShadowCopiesDescription {
		t.Fatalf("count=0 must produce the no-shadow posture finding, got %+v", got)
	}
	if got[0].EvidenceClass != core.EvidencePosture {
		t.Errorf("class = %s, want POSTURE", got[0].EvidenceClass)
	}

	fakePS(t, "3", nil)
	got = nil
	if err := vssCheck(context.Background(), &got); err != nil || len(got) != 0 {
		t.Fatalf("existing shadow copies: findings=%v err=%v, want none", got, err)
	}
}

func TestGuestCheckUsesRIDStateNotLocalizedName(t *testing.T) {
	cases := map[string]struct {
		out      string
		findings int
		wantErr  bool
	}{
		"enabled":      {"True", 1, false},
		"disabled":     {"False", 0, false},
		"absent":       {"absent", 0, false},
		"unexpected":   {"Konuk", 0, true},
		"empty output": {"", 0, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fakePS(t, tc.out, nil)
			var got []core.Finding
			err := guestCheck(context.Background(), &got)
			if (err != nil) != tc.wantErr || len(got) != tc.findings {
				t.Fatalf("findings=%d err=%v, want findings=%d err=%v", len(got), err, tc.findings, tc.wantErr)
			}
		})
	}
}

func TestSecureBootSeparatesUnsupportedFromUnavailable(t *testing.T) {
	fakePS(t, "unsupported", nil)
	var got []core.Finding
	if err := secureBootCheck(context.Background(), &got); err != nil || len(got) != 1 || got[0].Risk != core.RiskInfo {
		t.Fatalf("unsupported platform: findings=%+v err=%v", got, err)
	}

	fakePS(t, "", errors.New("exit status 1: Access was denied"))
	got = nil
	if err := secureBootCheck(context.Background(), &got); err == nil || len(got) != 0 {
		t.Fatalf("permission failure must be unavailable, not a finding: findings=%+v err=%v", got, err)
	}
}

func TestBitLockerParsesEnumState(t *testing.T) {
	for out, want := range map[string]int{
		"FullyDecrypted|Off": 1,
		"FullyEncrypted|On":  0,
		"FullyEncrypted|Off": 1, // suspended protection
	} {
		fakePS(t, out, nil)
		var got []core.Finding
		if err := bitlockerCheck(context.Background(), &got); err != nil || len(got) != want {
			t.Errorf("%s: findings=%d err=%v, want %d", out, len(got), err, want)
		}
	}
	fakePS(t, "", errors.New("exit status 1"))
	var got []core.Finding
	if err := bitlockerCheck(context.Background(), &got); err == nil || len(got) != 0 {
		t.Fatalf("BitLocker query failure: findings=%d err=%v", len(got), err)
	}
}

func okCheck(name string, n int) check {
	return check{name, func(_ context.Context, out *[]core.Finding) error {
		for i := 0; i < n; i++ {
			*out = append(*out, mk(core.RiskMedium, name+" observed", "observed", "", 60))
		}
		return nil
	}}
}

func failCheck(name string) check {
	return check{name, func(_ context.Context, out *[]core.Finding) error {
		*out = append(*out, mk(core.RiskMedium, name+" must be discarded", "x", "", 60))
		return errors.New("exit status 1: Access denied\r\nsecond line")
	}}
}

func TestRunChecksReportsUnavailableChecksAsPartial(t *testing.T) {
	findings, err := runChecks(context.Background(), []check{okCheck("A", 1), failCheck("B"), okCheck("C", 0)})
	if !errors.Is(err, core.ErrPartialCoverage) {
		t.Fatalf("err = %v, want partial coverage", err)
	}
	if !strings.Contains(err.Error(), "1 of 3") || !strings.Contains(err.Error(), "B (exit status 1: Access denied)") {
		t.Errorf("partial error must name the check and first reason line: %v", err)
	}
	if len(findings) != 1 || findings[0].Title != "A observed" {
		t.Fatalf("findings = %+v, want only the successful check's finding", findings)
	}

	res := core.Run(context.Background(), stubScanner{list: []check{okCheck("A", 0), failCheck("B")}}, &core.Config{})
	if res.Status != core.StatusPartial || !res.AssessmentCoverageSufficient {
		t.Fatalf("registry status=%s sufficient=%v, want partial/sufficient (posture-only)", res.Status, res.AssessmentCoverageSufficient)
	}
}

func TestRunChecksAllUnavailableIsFailure(t *testing.T) {
	res := core.Run(context.Background(), stubScanner{list: []check{failCheck("A"), failCheck("B")}}, &core.Config{})
	if res.Status != core.StatusFailed || len(res.Findings) != 0 {
		t.Fatalf("status=%s findings=%d, want failed with no findings", res.Status, len(res.Findings))
	}
}

func TestRunChecksAllAvailableIsSuccess(t *testing.T) {
	findings, err := runChecks(context.Background(), []check{okCheck("A", 1), okCheck("B", 2)})
	if err != nil || len(findings) != 3 {
		t.Fatalf("findings=%d err=%v", len(findings), err)
	}
}

func TestRunChecksCancellationIsNotPartialCoverage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := runChecks(ctx, []check{okCheck("A", 1)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

type stubScanner struct{ list []check }

func (stubScanner) Name() string { return moduleName }
func (stubScanner) Heavy() bool  { return false }
func (s stubScanner) Scan(ctx context.Context, _ *core.Config) ([]core.Finding, error) {
	return runChecks(ctx, s.list)
}

func TestRegistryPostureFindingRecordsKeyValueAndData(t *testing.T) {
	f := withRegistryValue(mk(core.RiskHigh, "UAC is disabled", "d", "T1548.002", 80), uacKey, "EnableLUA", 0)
	if f.Details[core.LocatorRegistryKey] != `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` ||
		f.Details["value_name"] != "EnableLUA" || f.Details["value_data"] != uint32(0) {
		t.Fatalf("details = %+v", f.Details)
	}
	if !f.HasSourceLocator() || f.EvidenceClass != core.EvidencePosture {
		t.Fatalf("locator=%v class=%s", f.HasSourceLocator(), f.EvidenceClass)
	}
}
