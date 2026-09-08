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

type htmlData struct {
	R            *Report
	Confirmed    int
	Behavior     int
	Trace        int
	Supporting   int
	Groups       []moduleGroup
	Mitres       []mitreStat
	VerdictClass string
	VerdictLabel string
	Generated    string
	IconURI      string
	FontCSS      template.CSS // pre-built, safe to emit verbatim in <style>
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
	default:
		return "good", "Inconclusive"
	}
}

func buildData(r *Report) *htmlData {
	d := &htmlData{
		R:         r,
		Generated: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		IconURI:   iconDataURI,
		FontCSS:   template.CSS(displayFontCSS()),
	}
	groupMap := map[string]*moduleGroup{}
	mitreMap := map[string]int{}
	findings := append([]core.Finding(nil), r.Findings...)
	core.SortFindings(findings)

	for _, f := range findings {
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
	return d
}

func mitreURL(id string) string {
	return "https://attack.mitre.org/techniques/" +
		strings.ReplaceAll(id, ".", "/") + "/"
}
