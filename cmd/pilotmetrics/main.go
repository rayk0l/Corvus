// Command pilotmetrics reduces private Windows pilot reports to counts only.
// Raw hostnames, paths, command lines, and finding text are never emitted.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/report"
)

type Aggregate struct {
	FormatVersion         int            `json:"format_version"`
	Cohort                string         `json:"cohort"`
	Reports               int            `json:"reports"`
	DistinctDevices       int            `json:"distinct_devices"`
	ScannerVersion        string         `json:"scanner_version"`
	BuildCommit           string         `json:"build_commit"`
	ContentManifestSHA256 string         `json:"content_manifest_sha256"`
	Verdicts              map[string]int `json:"verdicts"`
	CollectorStatuses     map[string]int `json:"collector_statuses"`
	EvidenceClasses       map[string]int `json:"evidence_classes"`
	Incomplete            int            `json:"incomplete"`
	ProfilesUnavailable   int            `json:"profiles_unavailable"`
	HivesUnavailable      int            `json:"hives_unavailable"`
	FileRootsUnavailable  int            `json:"file_roots_unavailable"`
	MaxDurationSeconds    float64        `json:"max_duration_seconds"`
	AcceptancePassed      bool           `json:"acceptance_passed"`
	AcceptanceReasons     []string       `json:"acceptance_reasons,omitempty"`
}

func aggregate(reports []report.Report, cohort string) (Aggregate, error) {
	if cohort != "clean" && cohort != "lab" {
		return Aggregate{}, errors.New("cohort must be clean or lab")
	}
	a := Aggregate{FormatVersion: 1, Cohort: cohort, Reports: len(reports),
		Verdicts: map[string]int{}, CollectorStatuses: map[string]int{}, EvidenceClasses: map[string]int{},
		AcceptancePassed: true}
	seenHosts := map[string]bool{}
	if len(reports) == 0 {
		return Aggregate{}, errors.New("no reports supplied")
	}
	for _, r := range reports {
		if (r.SchemaVersion != "3.3" && r.SchemaVersion != "3.4") || r.Scanner != "corvus" || r.GOOS != "windows" || r.GOARCH != "amd64" {
			return Aggregate{}, errors.New("report is not a Corvus Windows x64 schema 3.3/3.4 report")
		}
		if (r.Profile != "standard" && r.Profile != "full") || r.Privilege != "elevated" || r.SensitiveEvidence {
			return Aggregate{}, errors.New("pilot report must be elevated full with sensitive evidence disabled")
		}
		if !r.ContentPack.SignatureRequired || !r.ContentPack.SignatureValid || !r.ContentPack.IntegrityValid || len(r.ContentPack.ManifestSHA256) != 64 {
			return Aggregate{}, errors.New("pilot report lacks a verified signed content pack identity")
		}
		if a.ScannerVersion == "" {
			a.ScannerVersion, a.BuildCommit, a.ContentManifestSHA256 = r.Version, r.BuildCommit, r.ContentPack.ManifestSHA256
		} else if a.ScannerVersion != r.Version || a.BuildCommit != r.BuildCommit || a.ContentManifestSHA256 != r.ContentPack.ManifestSHA256 {
			return Aggregate{}, errors.New("reports use different scanner builds or signed content packs")
		}
		seenHosts[strings.ToLower(r.Hostname)] = true
		a.Verdicts[string(r.Verdict)]++
		if !r.Complete {
			a.Incomplete++
		}
		a.ProfilesUnavailable += r.ScanScope.Profiles.Unavailable
		a.HivesUnavailable += r.ScanScope.Hives.Unavailable
		a.FileRootsUnavailable += r.ScanScope.FileRoots.Unavailable
		if r.Duration > a.MaxDurationSeconds {
			a.MaxDurationSeconds = r.Duration
		}
		for _, result := range r.Collectors {
			a.CollectorStatuses[string(result.Status)]++
		}
		for _, finding := range r.Findings {
			a.EvidenceClasses[string(finding.EvidenceClass)]++
		}
	}
	a.DistinctDevices = len(seenHosts)
	if cohort == "clean" {
		if a.DistinctDevices < 3 {
			a.AcceptanceReasons = append(a.AcceptanceReasons, "fewer than three distinct clean devices")
		}
		if a.Verdicts[string(core.VerdictSuspiciousActivity)] > 0 ||
			a.Verdicts[string(core.VerdictLikelyCompromised)] > 0 ||
			a.Verdicts[string(core.VerdictCompromised)] > 0 {
			a.AcceptanceReasons = append(a.AcceptanceReasons, "clean device produced a compromise-indicating verdict")
		}
	} else {
		a.AcceptanceReasons = append(a.AcceptanceReasons, "lab scenario expectations require manual review")
	}
	if a.MaxDurationSeconds > 2*60*60 {
		a.AcceptanceReasons = append(a.AcceptanceReasons, "full scan exceeded two hours")
	}
	a.AcceptancePassed = len(a.AcceptanceReasons) == 0
	return a, nil
}

func readReport(path string) (report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.Report{}, err
	}
	defer f.Close()
	const limit = 128 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return report.Report{}, err
	}
	if len(data) > limit {
		return report.Report{}, errors.New("report exceeds 128 MiB")
	}
	var r report.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return report.Report{}, err
	}
	return r, nil
}

func main() {
	input := flag.String("reports", "", "private directory of Corvus JSON reports")
	output := flag.String("out", "", "sanitized aggregate JSON path")
	cohort := flag.String("cohort", "clean", "clean or lab")
	flag.Parse()
	if *input == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "pilotmetrics: -reports and -out are required")
		os.Exit(2)
	}
	paths, err := filepath.Glob(filepath.Join(*input, "corvus_report_*.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "pilotmetrics: invalid report directory")
		os.Exit(2)
	}
	var reports []report.Report
	for _, path := range paths {
		r, err := readReport(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "pilotmetrics: could not read a report")
			os.Exit(2)
		}
		reports = append(reports, r)
	}
	result, err := aggregate(reports, *cohort)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pilotmetrics:", err)
		os.Exit(2)
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "pilotmetrics: serialization failed")
		os.Exit(2)
	}
	if err := os.WriteFile(*output, append(encoded, '\n'), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "pilotmetrics: could not write aggregate")
		os.Exit(2)
	}
	if !result.AcceptancePassed {
		os.Exit(1)
	}
}
