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
	Name     string
	Critical int
	High     int
	Medium   int
	Info     int
	Findings []findingView
}

type mitreStat struct {
	ID    string
	URL   string
	Count int
}

type htmlData struct {
	R            *Report
	Critical     int
	High         int
	Medium       int
	Info         int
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
	case core.VerdictClean:
		return "ok", "Clean"
	case core.VerdictSuspicious:
		return "warn", "Suspicious"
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

	for _, f := range r.Findings {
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
		switch f.Risk {
		case core.RiskCritical:
			d.Critical++
		case core.RiskHigh:
			d.High++
		case core.RiskMedium:
			d.Medium++
		default:
			d.Info++
		}

		g, ok := groupMap[f.Module]
		if !ok {
			g = &moduleGroup{Name: f.Module}
			groupMap[f.Module] = g
		}
		bump(g)

		view := findingView{Finding: f}
		keys := make([]string, 0, len(f.Details))
		for k := range f.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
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
		sort.SliceStable(g.Findings, func(i, j int) bool {
			return int(g.Findings[i].Risk) < int(g.Findings[j].Risk)
		})
		d.Groups = append(d.Groups, *g)
	}
	sort.Slice(d.Groups, func(i, j int) bool {
		wi := d.Groups[i].Critical*1000 + d.Groups[i].High*100 + d.Groups[i].Medium*10 + d.Groups[i].Info
		wj := d.Groups[j].Critical*1000 + d.Groups[j].High*100 + d.Groups[j].Medium*10 + d.Groups[j].Info
		if wi != wj {
			return wi > wj // most severe module first
		}
		return d.Groups[i].Name < d.Groups[j].Name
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
