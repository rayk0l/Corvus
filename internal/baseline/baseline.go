// Package baseline aggregates private schema 3.1 reports into a sanitized
// clean-host cohort summary. Raw reports and the local manifest remain inputs
// only and are never copied into the aggregate.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
)

const (
	manifestFormat         = "1"
	aggregateFormat        = "1"
	BaselineCommit         = "1a037e6fe19e60d81816bffafbbf788589b3d4eb"
	BaselineScannerVersion = "3.1-baseline.1"
	minimumCohort          = 3
)

var (
	windowsVersion = regexp.MustCompile(`^(?:6\.[123]|10\.0)\.[0-9]{4,6}$`)
	windowsBuild   = regexp.MustCompile(`^[0-9]{4,6}(?:\.[0-9]{1,6})?$`)
	hex64          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	safeToken      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
)

type Manifest struct {
	FormatVersion  string     `json:"format_version"`
	BaselineCommit string     `json:"baseline_commit"`
	BinaryPath     string     `json:"binary_path"`
	Runs           []RunInput `json:"runs"`
}

type RunInput struct {
	ReportPath     string `json:"report_path"`
	OSVersion      string `json:"os_version"`
	OSBuild        string `json:"os_build"`
	OSArchitecture string `json:"os_architecture"`
	HostToken      string `json:"host_token"`
}

type Aggregate struct {
	FormatVersion                    string                       `json:"format_version"`
	Baseline                         string                       `json:"baseline"`
	HistoricalV0MeasurementAvailable bool                         `json:"historical_v0_measurement_available"`
	ReportSchemaVersion              string                       `json:"report_schema_version"`
	Commit                           string                       `json:"commit"`
	BinarySHA256                     string                       `json:"binary_sha256"`
	ScannerVersion                   string                       `json:"scanner_version"`
	CohortSize                       int                          `json:"cohort_size"`
	Platforms                        []PlatformCount              `json:"platforms"`
	ScanProfiles                     map[string]int               `json:"scan_profiles"`
	PrivilegeStates                  map[string]int               `json:"privilege_states"`
	ContentStates                    []ContentStateCount          `json:"content_states"`
	RunVerdicts                      map[string]int               `json:"run_verdicts"`
	Coverage                         CoverageAggregate            `json:"coverage"`
	CollectorCoverage                map[string]CollectorCoverage `json:"collector_coverage"`
	Findings                         FindingAggregate             `json:"findings"`
	Identity                         IdentityAggregate            `json:"identity_completeness"`
	ObservedTime                     ObservedTimeAggregate        `json:"observed_time_completeness"`
	Visibility                       VisibilityAggregate          `json:"visibility"`
	ProcessMultiplicity              ProcessMultiplicity          `json:"process_multiplicity"`
	LegacyV0Projection               LegacyProjection             `json:"legacy_v0_projection"`
	UnavailableMetrics               []string                     `json:"unavailable_metrics"`
}

type PlatformCount struct {
	OS                 string `json:"os"`
	OSVersion          string `json:"os_version"`
	OSBuild            string `json:"os_build"`
	OSArchitecture     string `json:"os_architecture"`
	BinaryArchitecture string `json:"binary_architecture"`
	Runs               int    `json:"runs"`
}

type ContentStateCount struct {
	VersionSHA256     string     `json:"version_sha256,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
	FilesVerified     int        `json:"files_verified"`
	IntegrityValid    bool       `json:"integrity_valid"`
	SignatureValid    bool       `json:"signature_valid"`
	SignatureRequired bool       `json:"signature_required"`
	Legacy            bool       `json:"legacy_unmanifested"`
	Ready             bool       `json:"ready"`
	Runs              int        `json:"runs"`
}

type NumericSummary struct {
	Minimum float64 `json:"minimum"`
	Maximum float64 `json:"maximum"`
	Mean    float64 `json:"mean"`
}

type CoverageAggregate struct {
	CompleteRuns   int            `json:"complete_runs"`
	IncompleteRuns int            `json:"incomplete_runs"`
	CancelledRuns  int            `json:"cancelled_runs"`
	TimedOutRuns   int            `json:"timed_out_runs"`
	Percent        NumericSummary `json:"coverage_percent"`
}

type CollectorCoverage struct {
	Required    int `json:"required_runs"`
	Success     int `json:"success"`
	Partial     int `json:"partial"`
	Failed      int `json:"failed"`
	Unsupported int `json:"unsupported"`
	Skipped     int `json:"skipped"`
	Errors      int `json:"errors"`
	Warnings    int `json:"warnings"`
}

type FindingAggregate struct {
	Total              int            `json:"total"`
	ByModule           map[string]int `json:"by_module"`
	ByKind             map[string]int `json:"by_kind"`
	ByEvidenceClass    map[string]int `json:"by_evidence_class"`
	ByAssessmentEffect map[string]int `json:"by_assessment_effect"`
}

type IdentityAggregate struct {
	ProcessScopedFindings    int            `json:"process_scoped_findings"`
	WithProcessID            int            `json:"with_process_id"`
	WithProcessStartTime     int            `json:"with_process_start_time"`
	CompleteProcessInstances int            `json:"complete_process_instances"`
	WithProcessName          int            `json:"with_process_name"`
	WithExecutablePath       int            `json:"with_executable_path"`
	MetadataUnavailable      map[string]int `json:"metadata_unavailable"`
}

type ObservedTimeAggregate struct {
	TotalFindings     int `json:"total_findings"`
	WithObservedAt    int `json:"with_observed_at"`
	WithoutObservedAt int `json:"without_observed_at"`
}

type VisibilityAggregate struct {
	CollectorErrors            int            `json:"collector_errors"`
	CollectorWarnings          int            `json:"collector_warnings"`
	ContentWarnings            int            `json:"content_warnings"`
	ProcessMetadataUnavailable map[string]int `json:"process_metadata_unavailable"`
}

type ProcessMultiplicity struct {
	CurrentPostDedupFindings            int `json:"current_post_dedup_findings"`
	FindingsWithRawObservationID        int `json:"findings_with_raw_observation_id"`
	DistinctRawObservations             int `json:"distinct_raw_observations"`
	RawObservationsWithMultipleFindings int `json:"raw_observations_with_multiple_findings"`
	FindingsWithCompleteProcessInstance int `json:"findings_with_complete_process_instance"`
	DistinctProcessInstances            int `json:"distinct_process_instances"`
}

type LegacyProjection struct {
	Label                      string `json:"label"`
	Status                     string `json:"status"`
	Method                     string `json:"method"`
	ProjectableFindings        int    `json:"projectable_findings"`
	UnprojectableFindings      int    `json:"unprojectable_findings"`
	ProjectedPostDedupFindings int    `json:"projected_post_dedup_findings"`
	RemovedByProjection        int    `json:"removed_by_projection"`
}

func Build(manifest Manifest) (Aggregate, error) {
	if manifest.FormatVersion != manifestFormat {
		return Aggregate{}, fmt.Errorf("manifest format must be %s", manifestFormat)
	}
	if manifest.BaselineCommit != BaselineCommit {
		return Aggregate{}, fmt.Errorf("baseline_commit must be pinned to %s", BaselineCommit)
	}
	if len(manifest.Runs) < minimumCohort {
		return Aggregate{}, fmt.Errorf("manifest must contain at least %d runs", minimumCohort)
	}
	binarySHA, err := fileSHA256(manifest.BinaryPath)
	if err != nil {
		return Aggregate{}, fmt.Errorf("hash baseline binary: %w", err)
	}

	aggregate := newAggregate(manifest.BaselineCommit, binarySHA)
	platforms := make(map[string]*PlatformCount)
	contentStates := make(map[string]*ContentStateCount)
	reportPaths := make(map[string]struct{})
	scanIDs := make(map[string]struct{})
	hostTokens := make(map[string]struct{})
	coverageTotal := 0.0
	for index, input := range manifest.Runs {
		if !windowsVersion.MatchString(input.OSVersion) {
			return Aggregate{}, fmt.Errorf("run %d OS version is not a supported Windows version", index+1)
		}
		if !windowsBuild.MatchString(input.OSBuild) || !validWindowsVersionBuild(input.OSVersion, input.OSBuild) {
			return Aggregate{}, fmt.Errorf("run %d OS build does not match OS version", index+1)
		}
		if !validWindowsArchitecture(input.OSArchitecture) {
			return Aggregate{}, fmt.Errorf("run %d OS architecture must be amd64, arm64, or 386", index+1)
		}
		if !hex64.MatchString(input.HostToken) {
			return Aggregate{}, fmt.Errorf("run %d host_token must be a lowercase SHA-256 HMAC", index+1)
		}
		if _, duplicate := hostTokens[input.HostToken]; duplicate {
			return Aggregate{}, fmt.Errorf("run %d: duplicate host_token", index+1)
		}
		hostTokens[input.HostToken] = struct{}{}
		reportPath, err := filepath.Abs(filepath.Clean(input.ReportPath))
		if err != nil {
			return Aggregate{}, fmt.Errorf("run %d: resolve report path: %w", index+1, err)
		}
		if _, duplicate := reportPaths[reportPath]; duplicate {
			return Aggregate{}, fmt.Errorf("run %d: duplicate report path", index+1)
		}
		reportPaths[reportPath] = struct{}{}
		rep, err := readReport(input.ReportPath)
		if err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
		if err := validateReport(rep, manifest.BaselineCommit, aggregate.ScannerVersion); err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
		if rep.ScanID == "" {
			return Aggregate{}, fmt.Errorf("run %d: report scan_id is empty", index+1)
		}
		if _, duplicate := scanIDs[rep.ScanID]; duplicate {
			return Aggregate{}, fmt.Errorf("run %d: duplicate report scan_id", index+1)
		}
		scanIDs[rep.ScanID] = struct{}{}
		if err := validateCollectorModel(rep); err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
		if aggregate.ScannerVersion == "" {
			aggregate.ScannerVersion = rep.Version
		}
		aggregate.CohortSize++
		aggregate.ScanProfiles[rep.Profile]++
		aggregate.PrivilegeStates[rep.Privilege]++
		aggregate.RunVerdicts[string(rep.Verdict)]++
		addPlatform(platforms, input, rep.GOARCH)
		if err := addContentState(contentStates, rep); err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
		if len(contentStates) > 1 {
			return Aggregate{}, fmt.Errorf("run %d: content state differs across cohort", index+1)
		}
		coverageTotal += rep.Coverage
		if index == 0 || rep.Coverage < aggregate.Coverage.Percent.Minimum {
			aggregate.Coverage.Percent.Minimum = rep.Coverage
		}
		if index == 0 || rep.Coverage > aggregate.Coverage.Percent.Maximum {
			aggregate.Coverage.Percent.Maximum = rep.Coverage
		}
		if rep.Complete {
			aggregate.Coverage.CompleteRuns++
		} else {
			aggregate.Coverage.IncompleteRuns++
		}
		if rep.Cancelled {
			aggregate.Coverage.CancelledRuns++
		}
		if rep.TimedOut {
			aggregate.Coverage.TimedOutRuns++
		}
		aggregate.Visibility.ContentWarnings += len(rep.ContentPack.Warnings)
		if err := aggregate.addCollectors(rep.Collectors); err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
		if err := aggregate.addFindings(rep.Findings); err != nil {
			return Aggregate{}, fmt.Errorf("run %d: %w", index+1, err)
		}
	}
	aggregate.Coverage.Percent.Mean = coverageTotal / float64(aggregate.CohortSize)
	aggregate.Platforms = sortedPlatforms(platforms)
	aggregate.ContentStates = sortedContentStates(contentStates)
	if aggregate.LegacyV0Projection.UnprojectableFindings > 0 {
		aggregate.LegacyV0Projection.Status = "partial"
	}
	return aggregate, nil
}

func newAggregate(commit, binarySHA string) Aggregate {
	return Aggregate{
		FormatVersion: aggregateFormat, Baseline: "schema-3.1-first-identity-aware-measurement",
		HistoricalV0MeasurementAvailable: false, ReportSchemaVersion: "3.1", Commit: commit, BinarySHA256: binarySHA,
		ScanProfiles: map[string]int{}, PrivilegeStates: map[string]int{}, RunVerdicts: map[string]int{},
		CollectorCoverage: map[string]CollectorCoverage{},
		Findings:          FindingAggregate{ByModule: map[string]int{}, ByKind: map[string]int{}, ByEvidenceClass: map[string]int{}, ByAssessmentEffect: map[string]int{}},
		Identity:          IdentityAggregate{MetadataUnavailable: map[string]int{}},
		Visibility:        VisibilityAggregate{ProcessMetadataUnavailable: map[string]int{}},
		LegacyV0Projection: LegacyProjection{
			Label: "legacy-v0-projection-not-historical-measurement", Status: "complete",
			Method: "within each run, retain one process_scanner finding per lowercase basename-without-.exe plus Details.pattern",
		},
		UnavailableMetrics: []string{
			"historical_pre_identity_v0_measurement",
			"raw_pre_dedup_candidate_counts_not_present_in_schema_3.1_reports",
			"process_observations_that_emitted_no_finding",
			"exact_access_failure_counts_without_structured_reason_codes",
			"per_finding_realized_verdict_contribution",
			"content_manifest_sha256_not_present_in_schema_3.1_reports",
		},
	}
}

func validateReport(rep report.Report, commit, scannerVersion string) error {
	if rep.SchemaVersion != "3.1" {
		return errors.New("baseline requires report schema 3.1")
	}
	if rep.Scanner != "corvus" {
		return errors.New("report producer must be corvus")
	}
	if rep.BuildCommit != commit {
		return errors.New("report build commit does not match baseline commit")
	}
	if rep.GOOS != "windows" {
		return errors.New("baseline accepts Windows reports only")
	}
	if rep.SensitiveEvidence {
		return errors.New("reports with sensitive evidence enabled are not accepted")
	}
	if rep.Version != BaselineScannerVersion || (scannerVersion != "" && rep.Version != scannerVersion) {
		return errors.New("scanner version is unsafe or differs across runs")
	}
	if !validWindowsArchitecture(rep.GOARCH) {
		return errors.New("report architecture is not a supported Windows architecture")
	}
	if rep.Profile != string(core.ProfileStandard) {
		return errors.New("baseline requires the standard profile")
	}
	if rep.Privilege != "elevated" && rep.Privilege != "standard" {
		return errors.New("report privilege state is invalid")
	}
	if !validVerdict(rep.Verdict) {
		return errors.New("report verdict is invalid")
	}
	if rep.Coverage < 0 || rep.Coverage > 100 {
		return errors.New("report coverage is outside 0-100")
	}
	if rep.ContentPack.FilesVerified < 0 {
		return errors.New("content files_verified must not be negative")
	}
	return nil
}

func (aggregate *Aggregate) addCollectors(results []core.Result) error {
	for _, result := range results {
		if !safeToken.MatchString(result.Scanner) {
			return errors.New("collector name is not a safe token")
		}
		counts := aggregate.CollectorCoverage[result.Scanner]
		if result.Required {
			counts.Required++
		}
		switch result.Status {
		case core.StatusSuccess:
			counts.Success++
		case core.StatusPartial:
			counts.Partial++
		case core.StatusFailed:
			counts.Failed++
		case core.StatusUnsupported:
			counts.Unsupported++
		case core.StatusSkipped:
			counts.Skipped++
		default:
			return errors.New("collector status is invalid")
		}
		if result.Error != "" {
			counts.Errors++
			aggregate.Visibility.CollectorErrors++
		}
		counts.Warnings += len(result.Warnings)
		aggregate.Visibility.CollectorWarnings += len(result.Warnings)
		aggregate.CollectorCoverage[result.Scanner] = counts
	}
	return nil
}

func validateCollectorModel(rep report.Report) error {
	expected := expectedCollectorNames()
	seen := make(map[string]struct{}, len(rep.Collectors))
	findingCounts := make(map[string]int)
	for _, finding := range rep.Findings {
		if !validFindingModule(finding.Module) || !validFindingKind(finding.Module, finding.Kind) {
			return errors.New("finding module or kind is not in the schema 3.1 baseline allowlist")
		}
		findingCounts[finding.Module]++
	}
	for _, result := range rep.Collectors {
		if _, duplicate := seen[result.Scanner]; duplicate {
			return errors.New("collector set contains a duplicate row")
		}
		seen[result.Scanner] = struct{}{}
		_, baseCollector := expected[result.Scanner]
		if !baseCollector && result.Scanner != "correlation_engine" {
			return errors.New("collector set contains an unexpected scanner")
		}
		if baseCollector && result.Required != expected[result.Scanner] {
			return errors.New("collector required state does not match standard profile")
		}
		if result.Scanner == "correlation_engine" && result.Required {
			return errors.New("correlation engine must not be required")
		}
		if result.FindingCount != findingCounts[result.Scanner] {
			return fmt.Errorf("collector %s finding_count does not match report findings", result.Scanner)
		}
		if result.FindingCount > 0 && result.Status != core.StatusSuccess && result.Status != core.StatusPartial {
			return fmt.Errorf("collector %s with status %s cannot contain findings", result.Scanner, result.Status)
		}
		if result.Scanner == "correlation_engine" && result.FindingCount == 0 {
			return errors.New("correlation_engine row requires at least one finding")
		}
	}
	for scanner := range expected {
		if _, present := seen[scanner]; !present {
			return fmt.Errorf("collector set is missing %s", scanner)
		}
	}
	for module, count := range findingCounts {
		if count > 0 {
			if _, present := seen[module]; !present {
				return fmt.Errorf("collector set has no row for finding module %s", module)
			}
		}
	}
	results := append([]core.Result(nil), rep.Collectors...)
	for i := range results {
		for _, finding := range rep.Findings {
			if finding.Module == results[i].Scanner {
				results[i].Findings = append(results[i].Findings, finding)
			}
		}
	}
	assessment := core.Assess(results, rep.ContentPack.Ready(), rep.TimedOut)
	if assessment.Coverage != rep.Coverage {
		return fmt.Errorf("coverage %.6g does not match collector model %.6g", rep.Coverage, assessment.Coverage)
	}
	if assessment.Complete != rep.Complete {
		return fmt.Errorf("complete=%t does not match collector model %t", rep.Complete, assessment.Complete)
	}
	if assessment.Verdict != rep.Verdict && !(assessment.Verdict == core.VerdictLimitedVisibility && rep.Verdict == core.VerdictInconclusive) {
		return fmt.Errorf("verdict=%s does not match finding assessment %s", rep.Verdict, assessment.Verdict)
	}
	return nil
}

func (aggregate *Aggregate) addFindings(findings []core.Finding) error {
	rawCounts := make(map[string]int)
	processInstances := make(map[string]struct{})
	legacyKeys := make(map[string]struct{})
	projectableThisRun := 0
	for _, finding := range findings {
		// Schema 3.1 reports predate the source-locator rule, so only the
		// 3.1 shape contract applies to baseline inputs.
		if err := finding.ValidateShape(); err != nil {
			return fmt.Errorf("invalid finding: %w", err)
		}
		if !validFindingModule(finding.Module) || !validFindingKind(finding.Module, finding.Kind) {
			return errors.New("finding module or kind is not in the schema 3.1 baseline allowlist")
		}
		aggregate.Findings.Total++
		aggregate.Findings.ByModule[finding.Module]++
		aggregate.Findings.ByKind[finding.Kind]++
		aggregate.Findings.ByEvidenceClass[string(finding.EvidenceClass)]++
		if finding.EvidenceClass.AffectsThreatAssessment() {
			aggregate.Findings.ByAssessmentEffect["eligible_to_affect"]++
		} else {
			aggregate.Findings.ByAssessmentEffect["supporting_only"]++
		}
		aggregate.ObservedTime.TotalFindings++
		if finding.ObservedAt != nil {
			aggregate.ObservedTime.WithObservedAt++
		} else {
			aggregate.ObservedTime.WithoutObservedAt++
		}
		if processScoped(finding) {
			aggregate.Identity.ProcessScopedFindings++
		}
		if finding.ProcessID != nil {
			aggregate.Identity.WithProcessID++
		}
		if finding.ProcessStartTime != nil {
			aggregate.Identity.WithProcessStartTime++
		}
		if finding.ProcessID != nil && finding.ProcessStartTime != nil {
			aggregate.Identity.CompleteProcessInstances++
		}
		if finding.ProcessName != "" {
			aggregate.Identity.WithProcessName++
		}
		if finding.ExecutablePath != "" {
			aggregate.Identity.WithExecutablePath++
		}
		for _, unavailable := range finding.ProcessMetadataUnavailable {
			if !validMetadataUnavailable(unavailable) {
				return errors.New("process metadata-unavailable key is not a safe token")
			}
			aggregate.Identity.MetadataUnavailable[unavailable]++
			aggregate.Visibility.ProcessMetadataUnavailable[unavailable]++
		}
		if finding.Module != "process_scanner" {
			continue
		}
		aggregate.ProcessMultiplicity.CurrentPostDedupFindings++
		if finding.RawObservationID != "" {
			aggregate.ProcessMultiplicity.FindingsWithRawObservationID++
			rawCounts[finding.RawObservationID]++
		}
		if finding.ProcessID != nil && finding.ProcessStartTime != nil {
			aggregate.ProcessMultiplicity.FindingsWithCompleteProcessInstance++
			key := fmt.Sprintf("%d|%s", *finding.ProcessID, finding.ProcessStartTime.UTC().Format(time.RFC3339Nano))
			processInstances[key] = struct{}{}
		}
		legacyKey, ok := legacyProcessKey(finding)
		if !ok {
			aggregate.LegacyV0Projection.UnprojectableFindings++
			continue
		}
		projectableThisRun++
		aggregate.LegacyV0Projection.ProjectableFindings++
		legacyKeys[legacyKey] = struct{}{}
	}
	aggregate.ProcessMultiplicity.DistinctRawObservations += len(rawCounts)
	for _, count := range rawCounts {
		if count > 1 {
			aggregate.ProcessMultiplicity.RawObservationsWithMultipleFindings++
		}
	}
	aggregate.ProcessMultiplicity.DistinctProcessInstances += len(processInstances)
	aggregate.LegacyV0Projection.ProjectedPostDedupFindings += len(legacyKeys)
	aggregate.LegacyV0Projection.RemovedByProjection += projectableThisRun - len(legacyKeys)
	return nil
}

func processScoped(finding core.Finding) bool {
	return finding.Module == "process_scanner" || finding.Module == "network_scanner" || finding.ProcessID != nil ||
		finding.ProcessStartTime != nil || finding.ProcessName != "" || finding.ExecutablePath != "" || len(finding.ProcessMetadataUnavailable) > 0
}

func legacyProcessKey(finding core.Finding) (string, bool) {
	name := strings.TrimSpace(finding.ProcessName)
	if name == "" {
		name, _ = finding.Details["process"].(string)
	}
	pattern, present := finding.Details["pattern"].(string)
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimSuffix(name, ".exe")
	if name == "" || !present {
		return "", false
	}
	return name + "|" + pattern, true
}

func addPlatform(platforms map[string]*PlatformCount, input RunInput, architecture string) {
	key := input.OSVersion + "|" + input.OSBuild + "|" + input.OSArchitecture + "|" + architecture
	if platforms[key] == nil {
		platforms[key] = &PlatformCount{
			OS: "windows", OSVersion: input.OSVersion, OSBuild: input.OSBuild,
			OSArchitecture: input.OSArchitecture, BinaryArchitecture: architecture,
		}
	}
	platforms[key].Runs++
}

func addContentState(states map[string]*ContentStateCount, rep report.Report) error {
	info := rep.ContentPack
	if info.Version != "" && !safeToken.MatchString(info.Version) {
		return errors.New("content-pack version is not a safe token")
	}
	createdKey := ""
	var createdAt *time.Time
	if !info.CreatedAt.IsZero() {
		created := info.CreatedAt.UTC()
		createdAt = &created
		createdKey = created.Format(time.RFC3339Nano)
	}
	key := fmt.Sprintf("%s|%s|%d|%t|%t|%t|%t", info.Version, createdKey, info.FilesVerified, info.IntegrityValid, info.SignatureValid, info.SignatureRequired, info.Legacy)
	if states[key] == nil {
		states[key] = &ContentStateCount{
			VersionSHA256: sha256Text(info.Version), CreatedAt: createdAt, FilesVerified: info.FilesVerified,
			IntegrityValid: info.IntegrityValid, SignatureValid: info.SignatureValid,
			SignatureRequired: info.SignatureRequired, Legacy: info.Legacy, Ready: info.Ready(),
		}
	}
	states[key].Runs++
	return nil
}

func sha256Text(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func sortedPlatforms(values map[string]*PlatformCount) []PlatformCount {
	keys := sortedKeys(values)
	out := make([]PlatformCount, 0, len(keys))
	for _, key := range keys {
		out = append(out, *values[key])
	}
	return out
}

func sortedContentStates(values map[string]*ContentStateCount) []ContentStateCount {
	keys := sortedKeys(values)
	out := make([]ContentStateCount, 0, len(keys))
	for _, key := range keys {
		out = append(out, *values[key])
	}
	return out
}

func sortedKeys[T any](values map[string]*T) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func validVerdict(verdict core.Verdict) bool {
	switch verdict {
	case core.VerdictNoIndicators, core.VerdictSuspiciousActivity, core.VerdictLikelyCompromised, core.VerdictCompromised, core.VerdictLimitedVisibility, core.VerdictInconclusive:
		return true
	default:
		return false
	}
}

func validWindowsArchitecture(architecture string) bool {
	return architecture == "amd64" || architecture == "arm64" || architecture == "386"
}

func validWindowsVersionBuild(version, build string) bool {
	if !windowsVersion.MatchString(version) || !windowsBuild.MatchString(build) {
		return false
	}
	versionParts := strings.Split(version, ".")
	buildParts := strings.Split(build, ".")
	return versionParts[len(versionParts)-1] == buildParts[0]
}

func validMetadataUnavailable(value string) bool {
	switch value {
	case "command_line", "executable_path", "process_identity", "process_name", "process_start_time":
		return true
	default:
		return false
	}
}

func expectedCollectorNames() map[string]bool {
	expected := make(map[string]bool)
	for _, scanner := range core.ProfileStandard.Modules() {
		expected[scanner] = true
	}
	expected["vulnerability_scanner"] = false
	return expected
}

func validFindingModule(module string) bool {
	if module == "correlation_engine" {
		return true
	}
	_, present := expectedCollectorNames()[module]
	return present
}

func validFindingKind(module, kind string) bool {
	if kind == module+".finding" {
		return true
	}
	switch module {
	case "correlation_engine":
		return false // no active correlation rules; see core.correlationRules
	case "eventlog_scanner":
		return kind == "eventlog.log_cleared" || kind == "eventlog.service_installed"
	case "file_scanner":
		return kind == "file.packed" || kind == "file.high_entropy" || kind == "file.rwx_section"
	case "network_scanner":
		return kind == "network.threat_intel_peer" || kind == "network.tor_exit_peer" || kind == "network.dual_use_process_peer" ||
			kind == "network.script_engine_peer" || kind == "network.user_path_connection"
	case "persistence_scanner":
		return kind == "persistence.suspicious"
	case "scheduled_task_scanner":
		return kind == "persistence.scheduled_task"
	case "port_scanner":
		return kind == "port.known_backdoor" || kind == "port.suspicious_listener" || kind == "port.exposed_service" || kind == "port.user_path_listener"
	case "process_scanner":
		return kind == "process.suspicious_cmdline" || kind == "process.bitsadmin_transfer" || kind == "process.cmd_echo_pipe" ||
			kind == "process.general_userland_base64like" || kind == "process.general_userland_hidden" ||
			kind == "process.powershell_network_method" || kind == "process.powershell_no_profile" || kind == "process.powershell_frombase64string"
	case "security_config_scanner":
		return kind == "security.control_disabled"
	}
	return false
}

func readReport(path string) (report.Report, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return report.Report{}, fmt.Errorf("open report: %w", err)
	}
	defer f.Close()
	var rep report.Report
	decoder := json.NewDecoder(f)
	if err := decoder.Decode(&rep); err != nil {
		return report.Report{}, fmt.Errorf("decode report: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return report.Report{}, errors.New("report contains trailing data")
	}
	return rep, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func WriteJSON(path string, aggregate Aggregate) error {
	raw, err := json.MarshalIndent(aggregate, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(filepath.Clean(path))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".corvus-baseline-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, filepath.Clean(path))
}
