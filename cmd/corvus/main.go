// Command corvus is the Corvus v3 cross-platform endpoint scanner.
//
// Phase 1 skeleton: core models, scanner contract, hosts collector,
// console output and a machine-readable JSON report.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rayk0l/corvus/internal/collectors/amcache"
	"github.com/rayk0l/corvus/internal/collectors/attackvec"
	"github.com/rayk0l/corvus/internal/collectors/browser"
	"github.com/rayk0l/corvus/internal/collectors/certstore"
	"github.com/rayk0l/corvus/internal/collectors/cred"
	"github.com/rayk0l/corvus/internal/collectors/dns"
	"github.com/rayk0l/corvus/internal/collectors/eventlog"
	"github.com/rayk0l/corvus/internal/collectors/filescan"
	"github.com/rayk0l/corvus/internal/collectors/hosts"
	"github.com/rayk0l/corvus/internal/collectors/memscan"
	"github.com/rayk0l/corvus/internal/collectors/network"
	"github.com/rayk0l/corvus/internal/collectors/persistence"
	"github.com/rayk0l/corvus/internal/collectors/ports"
	"github.com/rayk0l/corvus/internal/collectors/prefetch"
	"github.com/rayk0l/corvus/internal/collectors/process"
	"github.com/rayk0l/corvus/internal/collectors/pshistory"
	"github.com/rayk0l/corvus/internal/collectors/schedtask"
	"github.com/rayk0l/corvus/internal/collectors/secconfig"
	"github.com/rayk0l/corvus/internal/collectors/service"
	"github.com/rayk0l/corvus/internal/collectors/usb"
	"github.com/rayk0l/corvus/internal/collectors/vuln"
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/iocupdate"
	"github.com/rayk0l/corvus/internal/report"
)

var version = ""

// buildRegistry returns all available collectors in execution order.
// Platform-specific collectors register themselves here as phases land;
// the slice stays the single source of truth (legacy SCANNER_REGISTRY).
func buildRegistry() []core.Scanner {
	return []core.Scanner{
		filescan.New(),
		dns.New(),
		schedtask.New(),
		certstore.New(),
		hosts.New(),
		network.New(),
		ports.New(),
		process.New(),
		persistence.New(),
		pshistory.New(),
		eventlog.New(),
		usb.New(),
		attackvec.New(),
		browser.New(),
		cred.New(),
		service.New(),
		secconfig.New(),
		vuln.New(),
		prefetch.New(),
		amcache.New(),
		memscan.New(),
	}
}

func colorFor(r core.RiskLevel) string {
	switch r {
	case core.RiskCritical:
		return "[CRITICAL]"
	case core.RiskHigh:
		return "[HIGH]    "
	case core.RiskMedium:
		return "[MEDIUM]  "
	default:
		return "[INFO]    "
	}
}

func printFinding(f core.Finding) {
	fmt.Printf("  %s %s\n", colorFor(f.Risk), f.Title)
	if f.MitreID != "" {
		fmt.Printf("            MITRE: %s | Confidence: %d\n", f.MitreID, f.Confidence)
	}
}

func main() {
	outDir := flag.String("o", ".", "directory to save the JSON report")
	modules := flag.String("modules", "", "comma-separated collectors to run (default: all)")
	quick := flag.Bool("quick", false, "skip heavy collectors")
	low := flag.Bool("low", false, "low-impact mode: gentle pacing for weak endpoints")
	sigpack := flag.String("sigpack", "", "path to sigpack directory (IOC + signature intel)")
	list := flag.Bool("list-modules", false, "list available collectors and exit")
	updateIOCs := flag.Bool("update-iocs", false,
		"refresh sigpack intel from public feeds (abuse.ch, CISA KEV, community YARA) and exit")
	communityYara := flag.Bool("enable-community-yara", false,
		"load downloaded community rules (sigpack/tp/yara/community/) during file scans")
	flag.Parse()

	if *updateIOCs {
		dir := *sigpack
		if dir == "" {
			dir = "."
		}
		fmt.Printf("Corvus IOC update → %s\n\n", filepath.Join(dir, "tp"))
		sum := iocupdate.UpdateAll(dir)
		fmt.Printf("\n[+] done: %d target(s) updated, %d feed error(s); YARA packs: %d\n",
			len(sum.Updated), len(sum.Failed), sum.YARA.FeedsProcessed)
		return
	}

	registry := buildRegistry()
	if *list {
		fmt.Println("available collectors:")
		for _, s := range registry {
			heavy := ""
			if s.Heavy() {
				heavy = "  (heavy)"
			}
			fmt.Printf("  %-24s%s\n", s.Name(), heavy)
		}
		return
	}

	cfg := &core.Config{
		OutputDir:           *outDir,
		SkipHeavy:           *quick,
		LowImpact:           *low,
		SigpackDir:          *sigpack,
		EnableCommunityYARA: *communityYara,
	}
	if *modules != "" {
		cfg.Modules = make(map[string]bool)
		for _, m := range strings.Split(*modules, ",") {
			cfg.Modules[strings.TrimSpace(m)] = true
		}
	}

	start := time.Now()
	host, _ := os.Hostname()
	fmt.Printf("\nCorvus (%s/%s) — %s\n\n", runtime.GOOS, runtime.GOARCH, host)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var allFindings []core.Finding
	// ensure JSON emits [] instead of null on clean systems
	if allFindings == nil {
		allFindings = []core.Finding{}
	}
	for _, s := range registry {
		if cfg.SkipHeavy && s.Heavy() {
			fmt.Printf("== %s ==\n  [i] skipped (--quick)\n\n", strings.ToUpper(s.Name()))
			continue
		}
		if !cfg.IsModuleEnabled(s.Name()) {
			continue
		}
		fmt.Printf("== %s ==\n", strings.ToUpper(s.Name()))
		res := core.Run(ctx, s, cfg)
		if res.Err != nil {
			fmt.Printf("  [!] FAILED: %v\n", res.Err)
			continue
		}
		for _, f := range res.Findings {
			if err := f.Validate(); err != nil {
				fmt.Printf("  [!] invalid finding skipped: %v\n", err)
				continue
			}
			allFindings = append(allFindings, f)
			printFinding(f)
		}
		fmt.Printf("  [i] %d finding(s)\n\n", len(res.Findings))
	}

	core.SortFindings(allFindings)

	// ---- Cross-module correlation (attack chains) ----
	chains := core.Correlate(allFindings)
	if len(chains) > 0 {
		fmt.Println("\n== CORRELATION ENGINE ==")
		fmt.Printf("  [!] %d attack chain(s) detected:\n", len(chains))
		for _, c := range chains {
			if err := c.Validate(); err == nil {
				allFindings = append(allFindings, c)
				printFinding(c)
			}
		}
		core.SortFindings(allFindings)
	}

	score := core.CalculateRiskScore(allFindings)

	rep := report.New(version, runtime.GOOS, host)
	rep.ScanTime = time.Now().UTC()
	rep.Duration = time.Since(start).Seconds()
	rep.RiskScore = score
	rep.Findings = allFindings

	stamp := rep.ScanTime.Format("20060102_150405")
	jsonPath := filepath.Join(*outDir, fmt.Sprintf("corvus_report_%s.json", stamp))
	htmlPath := filepath.Join(*outDir, fmt.Sprintf("corvus_report_%s.html", stamp))

	if err := rep.WriteJSON(jsonPath); err != nil {
		fmt.Fprintf(os.Stderr, "[!] JSON report failed: %v\n", err)
		os.Exit(1)
	}
	if err := rep.WriteHTML(htmlPath); err != nil {
		fmt.Fprintf(os.Stderr, "[!] HTML report failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Risk score: %d/100\n  JSON: %s\n  HTML: %s\n", score, jsonPath, htmlPath)
}
