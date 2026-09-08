package core

import (
	"context"
	"errors"
	"testing"
)

type registryTestScanner struct {
	findings []Finding
	err      error
}

func (registryTestScanner) Name() string { return "registry_test_scanner" }
func (registryTestScanner) Heavy() bool  { return false }
func (s registryTestScanner) Scan(context.Context, *Config) ([]Finding, error) {
	return s.findings, s.err
}

func TestRunClassifiesExplicitPartialCoverageWithoutFindings(t *testing.T) {
	result := Run(context.Background(), registryTestScanner{err: ErrPartialCoverage}, &Config{})
	if result.Status != StatusPartial || !errors.Is(result.Err, ErrPartialCoverage) {
		t.Fatalf("partial coverage result = %+v", result)
	}

	result = Run(context.Background(), registryTestScanner{err: errors.New("collector failed")}, &Config{})
	if result.Status != StatusFailed {
		t.Fatalf("ordinary empty error result status = %s, want %s", result.Status, StatusFailed)
	}
}
