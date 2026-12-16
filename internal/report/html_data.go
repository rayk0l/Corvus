package report

import (
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/core"
)

// View models for the HTML dashboard: findings grouped per module with
// pre-rendered detail rows and MITRE links (legacy-style accordions).

type detailRow struct{ Key, Val string }

type findingView struct {
	core.Finding
	DetailRows []detailRow
	MitreURL   string
}

type moduleGroup struct {
	Name       string
	Confirmed  int
	Behavior   int
	Trace      int
	Supporting int
	Critical   int
	High       int
	Medium     int
	Info       int
	Findings   []findingView
}

type mitreStat struct {
	ID    string
	URL   string
	Count int
}

type collectorView struct {
	core.Result
	MetricRows []detailRow
}

type htmlData struct {
	R                *Report
	TopEvidence      []core.Finding
	VisibilityLimits []string
	NextActions      []string
	Confirmed        int
	Behavior         int
	Trace            int
	Supporting       int
	Collectors       []collectorView
	Groups           []moduleGroup
	Mitres           []mitreStat
	VerdictClass     string
	VerdictLabel     string
	StopReasonLabel  string
	RootExclusions   string
	Generated        string
	IconURI          string
	FontCSS          template.CSS // pre-built, safe to emit verbatim in <style>
}

func verdictStyle(verdict core.Verdict) (class, label string) {
	switch verdict {
	case core.VerdictNoIndicators:
		return "ok", "No indicators"
	case core.VerdictSuspiciousActivity:
		return "warn", "Suspicious activity"
	case core.VerdictLikelyCompromised:
		return "crit", "Likely compromised"
	case core.VerdictCompromised:
		return "crit", "Compromised"
	case core.VerdictLimitedVisibility, core.VerdictInconclusive:
		return "warn", "Görünürlük sınırlı"
	default:
		return "warn", "Görünürlük sınırlı"
	}
}

func buildData(r *Report) *htmlData {
	d := &htmlData{
		R:         r,
		Generated: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		IconURI:   iconDataURI,
		FontCSS:   template.CSS(displayFontCSS()),
	}
	switch r.StopReason {
	case "resource_pressure":
		d.StopReasonLabel = "sustained resource pressure"
	case "resource_monitor_unavailable":
		d.StopReasonLabel = "resource monitor unavailable"
	case "timeout":
		d.StopReasonLabel = "scan timeout"
	case "user_cancel":
		d.StopReasonLabel = "operator cancellation"
	default:
		d.StopReasonLabel = r.StopReason
	}
	if len(r.ScanScope.FileRootExclusions) > 0 {
		var keys []string
		for key := range r.ScanScope.FileRootExclusions {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var parts []string
		for _, key := range keys {
			parts = append(parts, fmt.Sprintf("%d %s", r.ScanScope.FileRootExclusions[key], key))
		}
		d.RootExclusions = strings.Join(parts, ", ")
	}
	groupMap := map[string]*moduleGroup{}
	mitreMap := map[string]int{}
	findings := append([]core.Finding(nil), r.Findings...)
	core.SortFindings(findings)
	if !r.ContentPack.Ready() {
		d.VisibilityLimits = append(d.VisibilityLimits, "Signed content pack unavailable or unverified; IOC and YARA assessment may be incomplete.")
	}
	if d.StopReasonLabel != "" {
		d.VisibilityLimits = append(d.VisibilityLimits, "Scan stopped early: "+d.StopReasonLabel)
	}
	if r.ScanScope.Profiles.Unavailable > 0 || r.ScanScope.Hives.Unavailable > 0 || r.ScanScope.FileRoots.Unavailable > 0 {
		d.VisibilityLimits = append(d.VisibilityLimits, fmt.Sprintf("Unavailable resources: %d profiles, %d user hives, %d file roots.",
			r.ScanScope.Profiles.Unavailable, r.ScanScope.Hives.Unavailable, r.ScanScope.FileRoots.Unavailable))
	}
	for _, result := range r.Collectors {
		if result.Required && result.Status != core.StatusSuccess && len(d.VisibilityLimits) < 4 {
			d.VisibilityLimits = append(d.VisibilityLimits, fmt.Sprintf("%s: %s", result.Scanner, result.Status))
		}
		view := collectorView{Result: result}
		if result.Metrics != nil && result.Metrics.FileScan != nil {
			view.MetricRows = fileScanMetricRows(result.Metrics.FileScan)
		}
		d.Collectors = append(d.Collectors, view)
	}

	for _, f := range findings {
		if core.Assess([]core.Result{{Findings: []core.Finding{f}}}, true, false).Verdict != core.VerdictNoIndicators && len(d.TopEvidence) < 3 {
			d.TopEvidence = append(d.TopEvidence, f)
		}
		if len(d.NextActions) < 3 {
			for _, action := range core.ActionsForFinding(f) {
				if len(d.NextActions) >= 3 {
					break
				}
				duplicate := false
				for _, existing := range d.NextActions {
					duplicate = duplicate || action == existing
				}
				if !duplicate {
					d.NextActions = append(d.NextActions, action)
				}
			}
		}
		bump := func(g *moduleGroup) {
			switch f.Risk {
			case core.RiskCritical:
				g.Critical++
			case core.RiskHigh:
				g.High++
			case core.RiskMedium:
				g.Medium++
			default:
				g.Info++
			}
		}
		switch f.EvidenceClass {
		case core.EvidenceConfirmedIndicator:
			d.Confirmed++
		case core.EvidenceMaliciousBehavior:
			d.Behavior++
		case core.EvidenceForensicTrace:
			d.Trace++
		default:
			d.Supporting++
		}

		g, ok := groupMap[f.Module]
		if !ok {
			g = &moduleGroup{Name: f.Module}
			groupMap[f.Module] = g
		}
		bump(g)
		switch f.EvidenceClass {
		case core.EvidenceConfirmedIndicator:
			g.Confirmed++
		case core.EvidenceMaliciousBehavior:
			g.Behavior++
		case core.EvidenceForensicTrace:
			g.Trace++
		default:
			g.Supporting++
		}

		if len(f.RecommendedActions) == 0 {
			f.RecommendedActions = core.ActionsForFinding(f)
		}
		view := findingView{Finding: f}
		view.DetailRows = append(view.DetailRows, detailRow{Key: "detected_at", Val: f.DetectedAt.UTC().Format(time.RFC3339Nano)})
		if f.ProcessID != nil {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "process_id", Val: fmt.Sprintf("%d", *f.ProcessID)})
		}
		if f.ProcessStartTime != nil {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "process_start_time", Val: f.ProcessStartTime.UTC().Format(time.RFC3339Nano)})
		}
		if f.ProcessName != "" {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "process_name", Val: f.ProcessName})
		}
		if f.ExecutablePath != "" {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "executable_path", Val: f.ExecutablePath})
		}
		if f.ObservedAt != nil {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "observed_at", Val: f.ObservedAt.UTC().Format(time.RFC3339Nano)})
		}
		if f.RawObservationID != "" {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "raw_observation_id", Val: f.RawObservationID})
		}
		if len(f.ProcessMetadataUnavailable) > 0 {
			view.DetailRows = append(view.DetailRows, detailRow{Key: "process_metadata_unavailable", Val: strings.Join(f.ProcessMetadataUnavailable, ", ")})
		}
		keys := make([]string, 0, len(f.Details))
		for k := range f.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if (k == "pid" && f.ProcessID != nil) ||
				(k == "process" && f.ProcessName != "") ||
				((k == "exe_path" || k == "process_path") && f.ExecutablePath != "") {
				continue
			}
			v := fmt.Sprintf("%v", f.Details[k])
			if strings.TrimSpace(v) == "" || v == "<nil>" || v == "[]" || v == "map[]" {
				continue
			}
			if len(v) > 600 {
				v = v[:600] + " …"
			}
			view.DetailRows = append(view.DetailRows, detailRow{Key: k, Val: v})
		}
		if id := strings.TrimSpace(f.MitreID); id != "" {
			view.MitreURL = mitreURL(id)
			mitreMap[id]++
		}
		g.Findings = append(g.Findings, view)
	}

	for _, g := range groupMap {
		d.Groups = append(d.Groups, *g)
	}
	sort.Slice(d.Groups, func(i, j int) bool {
		gi, gj := d.Groups[i], d.Groups[j]
		for _, counts := range [][2]int{
			{gi.Confirmed, gj.Confirmed},
			{gi.Behavior, gj.Behavior},
			{gi.Trace, gj.Trace},
			{gi.Supporting, gj.Supporting},
			{gi.Critical, gj.Critical},
			{gi.High, gj.High},
			{gi.Medium, gj.Medium},
			{gi.Info, gj.Info},
		} {
			if counts[0] != counts[1] {
				return counts[0] > counts[1]
			}
		}
		return gi.Name < gj.Name
	})

	for id, c := range mitreMap {
		d.Mitres = append(d.Mitres, mitreStat{ID: id, URL: mitreURL(id), Count: c})
	}
	sort.Slice(d.Mitres, func(i, j int) bool { return d.Mitres[i].Count > d.Mitres[j].Count })

	d.VerdictClass, d.VerdictLabel = verdictStyle(r.Verdict)
	if r.Verdict == core.VerdictLimitedVisibility || r.Verdict == core.VerdictInconclusive {
		action := "Review incomplete collector results and verify unavailable sources before relying on the absence of indicators."
		if r.StopReason == "resource_pressure" {
			action = "Record resource pressure, allow the endpoint to stabilize, and repeat the full scan while preserving this partial report."
		}
		if r.StopReason == "timeout" {
			action = "Review the unfinished phase and measured scope, then repeat the full scan with an appropriate timeout."
		}
		d.NextActions = append([]string{action}, d.NextActions...)
		if len(d.NextActions) > 3 {
			d.NextActions = d.NextActions[:3]
		}
	}
	if len(d.NextActions) == 0 {
		d.NextActions = []string{"Review collector limitations and verify any relevant endpoint activity before closing the assessment."}
	}
	return d
}

func fileScanMetricRows(m *core.FileScanMetrics) []detailRow {
	yara := fmt.Sprintf("YARA unavailable: %s", m.YARAFailureReason)
	if m.YARAEnabled {
		yara = fmt.Sprintf("YARA enabled: %d compiled rules from %d source files; %d load failures; engine %s via %s; SHA-256 %s",
			m.YARARulesLoaded, m.YARASourceFilesLoaded, m.YARALoadFailures,
			m.YARAExecutableVersion, m.YARAExecutableSource, m.YARAExecutableSHA256)
	}
	exitCodes := make([]string, 0, len(m.YARAExitCodes))
	for code := range m.YARAExitCodes {
		exitCodes = append(exitCodes, code)
	}
	sort.Strings(exitCodes)
	exitSummary := make([]string, 0, len(exitCodes))
	for _, code := range exitCodes {
		exitSummary = append(exitSummary, fmt.Sprintf("exit %s=%d", code, m.YARAExitCodes[code]))
	}
	rows := []detailRow{
		{Key: "YARA", Val: yara},
		{Key: "YARA processes", Val: fmt.Sprintf("%d invocations; %s", m.YARAProcessInvocations, strings.Join(exitSummary, "; "))},
		{Key: "Scope", Val: fmt.Sprintf("%d roots; max depth %d; full disk=%t", m.RootsConfigured, m.MaxDepth, m.FullDisk)},
		{Key: "Discovery", Val: fmt.Sprintf("%d discovered; %d considered; completed=%t", m.FilesDiscovered, m.FilesConsidered, m.DiscoveryCompleted)},
		{Key: "Analysis", Val: fmt.Sprintf("%d attempted; %d opened; completed=%t", m.FilesAnalysisAttempted, m.FilesOpened, m.AnalysisCompleted)},
		{Key: "Stages", Val: fmt.Sprintf("%d hashed; %d signature-scanned; %d PE analysis attempts; %d YARA-scanned",
			m.FilesHashed, m.FilesStringScanned, m.PEFilesAnalysisAttempted, m.FilesYARAScanned)},
		{Key: "Bytes", Val: fmt.Sprintf("%d hashed; %d signature-scanned; %d YARA-scanned", m.BytesHashed, m.BytesStringScanned, m.BytesYARAScanned)},
		{Key: "Exclusions", Val: fmt.Sprintf("%d whole files skipped; %d directory roots excluded; %d native magic probes", m.FilesSkipped, m.DirectoriesExcluded, m.NativeMagicProbes)},
		{Key: "Timing", Val: fmt.Sprintf("content %.3fs; discovery %.3fs; analysis %.3fs; hash cumulative %.3fs; signature cumulative %.3fs; PE cumulative %.3fs; YARA cumulative %.3fs",
			m.ContentLoadSeconds, m.DiscoverySeconds, m.AnalysisSeconds, m.HashCumulativeSeconds,
			m.SignatureCumulativeSeconds, m.PECumulativeSeconds, m.YARACumulativeSeconds)},
	}
	if m.YARAStderr != "" {
		rows = append(rows, detailRow{Key: "YARA stderr", Val: m.YARAStderr})
	}
	for _, entry := range sortedReasonRows("file processing", m.FileSkipReasons) {
		rows = append(rows, entry)
	}
	for _, entry := range sortedReasonRows("directory skip", m.DirectorySkipReasons) {
		rows = append(rows, entry)
	}
	for _, entry := range sortedReasonRows("directory read error", m.DirectoryReadErrors) {
		rows = append(rows, entry)
	}
	return rows
}

func sortedReasonRows(prefix string, reasons map[string]int) []detailRow {
	keys := make([]string, 0, len(reasons))
	for key := range reasons {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	rows := make([]detailRow, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, detailRow{Key: prefix + ": " + key, Val: fmt.Sprintf("%d", reasons[key])})
	}
	return rows
}

func mitreURL(id string) string {
	return "https://attack.mitre.org/techniques/" +
		strings.ReplaceAll(id, ".", "/") + "/"
}
