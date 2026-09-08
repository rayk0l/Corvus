// Command corvus is the Corvus cross-platform endpoint scanner.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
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
	"github.com/rayk0l/corvus/internal/report"
	contents "github.com/rayk0l/corvus/internal/sigpack"
)

var (
	version              = "dev"
	buildCommit          = ""
	sigpackPublicKey     = ""
	requireSignedSigpack = "false"
)

func buildRegistry() []core.Scanner {
	return []core.Scanner{
		filescan.New(), dns.New(), schedtask.New(), certstore.New(), hosts.New(),
		network.New(), ports.New(), process.New(), persistence.New(), pshistory.New(),
		eventlog.New(), usb.New(), attackvec.New(), browser.New(), cred.New(),
		service.New(), secconfig.New(), vuln.New(), prefetch.New(), amcache.New(),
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

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("corvus", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("o", ".", "directory to save reports")
	modules := fs.String("modules", "", "comma-separated collector override")
	profileName := fs.String("profile", string(core.ProfileStandard), "quick, standard, or deep")
	quickAlias := fs.Bool("quick", false, "deprecated alias for --profile quick")
	sigpackPath := fs.String("sigpack", "", "path to sigpack directory")
	list := fs.Bool("list-modules", false, "list available collectors and exit")
	verifyPack := fs.Bool("verify-sigpack", false, "verify content pack and exit")
	timeout := fs.Duration("timeout", 0, "overall scan timeout (0 uses profile default)")
	communityYara := fs.Bool("enable-community-yara", false, "enable community YARA rules in deep scans")
	includeSensitive := fs.Bool("include-sensitive-evidence", false, "include raw command evidence in reports")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	registry := buildRegistry()
	known := make(map[string]bool, len(registry))
	for _, scanner := range registry {
		known[scanner.Name()] = true
	}
	if *list {
		fmt.Fprintln(stdout, "available collectors:")
		for _, scanner := range registry {
			note := ""
			if scanner.Name() == "vulnerability_scanner" {
				note = "  (temporarily disabled)"
			} else if scanner.Heavy() {
				note = "  (heavy)"
			}
			fmt.Fprintf(stdout, "  %-24s%s\n", scanner.Name(), note)
		}
		return 0
	}

	if *quickAlias {
		*profileName = string(core.ProfileQuick)
	}
	profile, err := core.ParseProfile(*profileName)
	if err != nil {
		fmt.Fprintf(stderr, "[!] %v\n", err)
		return 1
	}
	moduleSet := profile.ModuleSet()
	if strings.TrimSpace(*modules) != "" {
		moduleSet = make(map[string]bool)
		for _, raw := range strings.Split(*modules, ",") {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if !known[name] {
				fmt.Fprintf(stderr, "[!] unknown module %q; use --list-modules\n", name)
				return 1
			}
			moduleSet[name] = true
		}
		if len(moduleSet) == 0 {
			fmt.Fprintln(stderr, "[!] --modules did not select any collectors")
			return 1
		}
	}

	executable, _ := os.Executable()
	packDir, discoverErr := contents.Discover(*sigpackPath, executable)
	requireSigned, boolErr := strconv.ParseBool(requireSignedSigpack)
	publicKey, keyErr := contents.ParsePublicKey(sigpackPublicKey)
	var packInfo contents.Info
	packReady := false
	if discoverErr == nil && boolErr == nil && keyErr == nil {
		packInfo, err = contents.Verify(packDir, publicKey, requireSigned)
		packReady = err == nil && packInfo.Ready()
	} else {
		switch {
		case discoverErr != nil:
			err = discoverErr
		case boolErr != nil:
			err = boolErr
		default:
			err = keyErr
		}
	}
	if err != nil {
		packInfo.Path = packDir
		packInfo.SignatureRequired = requireSigned
		packInfo.Warnings = append(packInfo.Warnings, err.Error())
		fmt.Fprintf(stderr, "[!] content pack unavailable: %v\n", err)
	} else {
		for _, warning := range packInfo.Warnings {
			fmt.Fprintf(stderr, "[!] sigpack: %s\n", warning)
		}
	}
	if *verifyPack {
		if packReady {
			fmt.Fprintf(stdout, "sigpack OK: %s (%d verified files)\n", packInfo.Version, packInfo.FilesVerified)
			return 0
		}
		return 2
	}

	cfg := &core.Config{
		OutputDir:           *outDir,
		Modules:             moduleSet,
		EnableCommunityYARA: *communityYara && profile == core.ProfileDeep,
		Profile:             string(profile),
		DeepScan:            profile == core.ProfileDeep,
		IncludeSensitive:    *includeSensitive,
	}
	if packReady {
		// Never expose an unverified directory to collectors. Native
		// telemetry still runs without content, but IOC/YARA layers remain
		// empty and the final assessment is explicitly incomplete.
		cfg.SigpackDir = packDir
	}
	if *timeout <= 0 {
		switch profile {
		case core.ProfileQuick:
			*timeout = 5 * time.Minute
		case core.ProfileDeep:
			*timeout = 2 * time.Hour
		default:
			*timeout = 30 * time.Minute
		}
	}
	baseCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(baseCtx, *timeout)
	defer cancel()

	start := time.Now()
	host, _ := os.Hostname()
	fmt.Fprintf(stdout, "\nCorvus %s (%s/%s) — %s [%s]\n\n", version, runtime.GOOS, runtime.GOARCH, host, profile)
	allFindings := []core.Finding{}
	results := make([]core.Result, 0, len(registry)+1)
	for scannerIndex, scanner := range registry {
		if !moduleSet[scanner.Name()] {
			results = append(results, core.Result{Scanner: scanner.Name(), Status: core.StatusSkipped})
			continue
		}
		fmt.Fprintf(stdout, "== %s ==\n", strings.ToUpper(scanner.Name()))
		res := core.Run(ctx, scanner, cfg)
		res.Required = moduleRequired(moduleSet, scanner.Name(), runtime.GOOS)
		valid := make([]core.Finding, 0, len(res.Findings))
		for _, finding := range res.Findings {
			if validationErr := finding.Validate(); validationErr != nil {
				res.Warnings = append(res.Warnings, validationErr.Error())
				fmt.Fprintf(stdout, "  [!] invalid finding skipped: %v\n", validationErr)
				continue
			}
			valid = append(valid, finding)
			allFindings = append(allFindings, finding)
			printFindingTo(stdout, finding)
		}
		res.Findings = valid
		res.FindingCount = len(valid)
		if res.Err != nil {
			fmt.Fprintf(stdout, "  [!] %s: %v\n", strings.ToUpper(string(res.Status)), res.Err)
		}
		fmt.Fprintf(stdout, "  [i] %d finding(s), status=%s\n\n", len(valid), res.Status)
		results = append(results, res)
		if ctx.Err() != nil {
			for _, pending := range registry[scannerIndex+1:] {
				results = append(results, pendingResult(moduleSet, pending.Name(), runtime.GOOS))
			}
			break
		}
	}

	core.SortFindings(allFindings)
	chains := core.Correlate(allFindings)
	if len(chains) > 0 {
		correlationResult := core.Result{
			Scanner: "correlation_engine", Status: core.StatusSuccess,
			StartedAt: time.Now().UTC(), Findings: chains, FindingCount: len(chains),
		}
		for _, chain := range chains {
			if validationErr := chain.Validate(); validationErr == nil {
				allFindings = append(allFindings, chain)
				printFindingTo(stdout, chain)
			}
		}
		results = append(results, correlationResult)
		core.SortFindings(allFindings)
	}

	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	assessment := core.Assess(results, packReady, timedOut)
	rep := report.New(version, runtime.GOOS, host)
	rep.ScanID = newScanID()
	rep.BuildCommit = buildCommit
	rep.GOARCH = runtime.GOARCH
	rep.Profile = string(profile)
	rep.Privilege = privilegeLevel()
	rep.ScanTime = time.Now().UTC()
	rep.Duration = time.Since(start).Seconds()
	rep.Verdict = assessment.Verdict
	rep.Coverage = assessment.Coverage
	rep.Complete = assessment.Complete
	rep.Cancelled = baseCtx.Err() != nil
	rep.TimedOut = timedOut
	rep.SensitiveEvidence = *includeSensitive
	rep.ContentPack = packInfo
	rep.Collectors = results
	rep.Findings = allFindings

	stamp := rep.ScanTime.Format("20060102T150405.000000000Z")
	base := fmt.Sprintf("corvus_report_%s_%s", stamp, rep.ScanID[:8])
	jsonPath := filepath.Join(*outDir, base+".json")
	htmlPath := filepath.Join(*outDir, base+".html")
	if err := rep.WriteJSON(jsonPath); err != nil {
		fmt.Fprintf(stderr, "[!] JSON report failed: %v\n", err)
		return 1
	}
	if err := rep.WriteHTML(htmlPath); err != nil {
		fmt.Fprintf(stderr, "[!] HTML report failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Assessment: %s | Coverage: %.0f%%\n  JSON: %s\n  HTML: %s\n", rep.Verdict, rep.Coverage, jsonPath, htmlPath)
	return scanExitCode(rep.Cancelled, rep.Complete)
}

func printFindingTo(w io.Writer, finding core.Finding) {
	fmt.Fprintf(w, "  %s [%s] %s\n", colorFor(finding.Risk), finding.EvidenceClass.Label(), finding.Title)
	if finding.MitreID != "" {
		fmt.Fprintf(w, "            MITRE: %s | Confidence: %d\n", finding.MitreID, finding.Confidence)
		return
	}
	fmt.Fprintf(w, "            Confidence: %d\n", finding.Confidence)
}

func newScanID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%032x", time.Now().UnixNano())
}

func moduleRequired(selected map[string]bool, name, goos string) bool {
	return selected[name] && core.ModuleSupported(name, goos)
}

func pendingResult(selected map[string]bool, name, goos string) core.Result {
	if selected[name] && !core.ModuleSupported(name, goos) {
		return core.Result{Scanner: name, Status: core.StatusUnsupported}
	}
	required := moduleRequired(selected, name, goos)
	message := ""
	if required {
		message = "scan ended before collector ran"
	}
	return core.Result{Scanner: name, Status: core.StatusSkipped, Required: required, Error: message}
}

func scanExitCode(cancelled, complete bool) int {
	if cancelled {
		return 130
	}
	if !complete {
		return 2
	}
	return 0
}
