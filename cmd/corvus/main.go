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
	"sync/atomic"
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
	"github.com/rayk0l/corvus/internal/core"
	"github.com/rayk0l/corvus/internal/profiles"
	"github.com/rayk0l/corvus/internal/report"
	contents "github.com/rayk0l/corvus/internal/sigpack"
)

var (
	version              = "dev"
	buildCommit          = ""
	sigpackPublicKey     = ""
	requireSignedSigpack = "false"
	yaraExecutableSHA256 = ""
)

func buildRegistry() []core.Scanner {
	return []core.Scanner{
		process.New(), network.New(), ports.New(), memscan.New(), dns.New(),
		schedtask.New(), certstore.New(), hosts.New(), persistence.New(), pshistory.New(),
		eventlog.New(), usb.New(), attackvec.New(), browser.New(), cred.New(),
		service.New(), secconfig.New(), prefetch.New(), amcache.New(),
		filescan.New(),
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
	outDir := fs.String("o", "", "directory to save reports (Windows default: LOCALAPPDATA\\Corvus\\reports)")
	modules := fs.String("modules", "", "comma-separated collector override")
	profileName := fs.String("profile", string(core.ProfileFull), "full scan (standard and deep are aliases)")
	quickAlias := fs.Bool("quick", false, "retired quick scan (returns an error)")
	sigpackPath := fs.String("sigpack", "", "path to sigpack directory")
	list := fs.Bool("list-modules", false, "list available collectors and exit")
	verifyPack := fs.Bool("verify-sigpack", false, "verify content pack and exit")
	timeout := fs.Duration("timeout", 0, "overall scan timeout (0 uses 2h default)")
	communityYara := fs.Bool("enable-community-yara", false, "enable locally verified community YARA rules")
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
			fmt.Fprintf(stdout, "  %s\n", scanner.Name())
		}
		return 0
	}

	if *quickAlias {
		fmt.Fprintln(stderr, "[!] quick scan is retired; run the full scan without -quick")
		return 1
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
		packInfo, err = contents.Verify(packDir, publicKey, requireSigned, version)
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
	if err := fullScanPreflight(runtime.GOOS, strings.TrimSpace(*modules) != "", privilegeLevel(), requireSigned, packReady); err != nil {
		fmt.Fprintf(stderr, "[!] %v\n", err)
		return 2
	}
	if *outDir == "" {
		*outDir, err = defaultOutputDir(runtime.GOOS, os.Getenv("LOCALAPPDATA"))
		if err != nil {
			fmt.Fprintf(stderr, "[!] %v\n", err)
			return 1
		}
	}
	*outDir, err = preflightOutputDir(*outDir)
	if err != nil {
		fmt.Fprintf(stderr, "[!] report directory is not writable: %v\n", err)
		return 1
	}
	var fixedRoots []string
	var excludedRoots map[string]int
	if runtime.GOOS == "windows" {
		fixedRoots, excludedRoots = filescan.WindowsDriveRoots()
	}
	var fileWorkers atomic.Int32
	fileWorkers.Store(4)
	console := newConsole(stdout)

	cfg := &core.Config{
		OutputDir:            *outDir,
		Modules:              moduleSet,
		EnableCommunityYARA:  *communityYara,
		Profile:              string(profile),
		FullDisk:             true,
		FileRoots:            fixedRoots,
		FileWorkers:          &fileWorkers,
		FileProgress:         func(p core.FileProgress) { console.fileProgress(p) },
		IncludeSensitive:     *includeSensitive,
		YARAExecutableSHA256: yaraExecutableSHA256,
	}
	if packReady {
		// Never expose an unverified directory to collectors. Native
		// telemetry still runs without content, but IOC/YARA layers remain
		// empty and the final assessment is explicitly incomplete.
		cfg.SigpackDir = packDir
	}
	if *timeout <= 0 {
		*timeout = 2 * time.Hour
	}
	start := time.Now()
	baseCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	timeoutCtx, cancelTimeout := context.WithTimeout(baseCtx, *timeout)
	defer cancelTimeout()
	ctx, cancelCause := context.WithCancelCause(timeoutCtx)
	defer cancelCause(nil)
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	var resourceThrottleEvents atomic.Int32
	go func() {
		defer close(monitorDone)
		watchResources(monitorCtx, &fileWorkers, cancelCause, func(message string) {
			if strings.Contains(message, "file workers adjusted") {
				resourceThrottleEvents.Add(1)
			}
			if strings.Contains(message, "saving partial report") {
				console.error(message)
			} else {
				console.warning(message)
			}
		})
	}()
	var scope core.ScanScope
	scope.FileRoots.Discovered = len(fixedRoots)
	if runtime.GOOS == "windows" {
		scope.FileRootPolicy = "fixed_drive_letters"
		scope.FileRootExclusions = excludedRoots
	}
	var profileResult *core.Result
	if runtime.GOOS == "windows" {
		inventory, inventoryErr := profiles.Discover(ctx)
		cfg.UserProfiles = inventory
		scope.Profiles.Discovered = len(inventory)
		scope.Hives.Discovered = len(inventory)
		notAccessed := 0
		for _, profile := range inventory {
			if profile.PathNotAccessed != "" {
				notAccessed++
			}
			if profile.NotPresent {
				scope.Profiles.NotPresent++
				scope.Hives.NotPresent++
				continue
			}
			scope.Profiles.Attempted++
			scope.Hives.Attempted++
			if !profile.Accessible {
				scope.Profiles.Unavailable++
			}
			if !profile.HiveAccessible {
				scope.Hives.Unavailable++
			}
		}
		if inventoryErr != nil || scope.Profiles.Attempted == 0 || scope.Profiles.Unavailable > 0 || scope.Hives.Unavailable > 0 {
			message := fmt.Sprintf("profile inventory incomplete: profiles=%d attempted=%d not_present=%d inaccessible=%d hives_inaccessible=%d", len(inventory), scope.Profiles.Attempted, scope.Profiles.NotPresent, scope.Profiles.Unavailable, scope.Hives.Unavailable)
			if notAccessed > 0 {
				message += fmt.Sprintf("; profile paths not accessed (network, device or unverified local path)=%d", notAccessed)
			}
			if inventoryErr != nil {
				message += "; " + inventoryErr.Error()
			}
			profileResult = &core.Result{Scanner: "profile_inventory", Required: true, Status: core.StatusPartial, Error: message}
			if inventoryErr != nil || scope.Profiles.Attempted == 0 {
				profileResult.Status = core.StatusFailed
			}
		}
	}

	host, _ := os.Hostname()
	fmt.Fprintf(stdout, "\nCorvus %s (%s/%s) — %s [%s]\n\n", version, runtime.GOOS, runtime.GOARCH, host, profile)
	console.status(fmt.Sprintf("Preflight: privilege=%s; signed pack=%t; fixed drives=%s; reports=%s", privilegeLevel(), packReady && packInfo.SignatureValid, strings.Join(fixedRoots, ","), *outDir))
	allFindings := []core.Finding{}
	results := make([]core.Result, 0, len(registry)+1)
	if strings.TrimSpace(*modules) != "" {
		results = append(results, core.Result{Scanner: "diagnostic_module_selection", Status: core.StatusPartial, Required: true, Error: "only selected collectors ran; this is a diagnostic run", AssessmentCoverageSufficient: false})
	}
	if runtime.GOOS == "windows" && len(fixedRoots) == 0 {
		results = append(results, core.Result{Scanner: "fixed_drive_inventory", Status: core.StatusFailed, Required: true, Error: "no local fixed drive roots discovered"})
	}
	if profileResult != nil {
		results = append(results, *profileResult)
	}
	selectedTotal, selectedDone := 0, 0
	for _, scanner := range registry {
		if moduleSet[scanner.Name()] {
			selectedTotal++
		}
	}
	baseReport := report.New(version, runtime.GOOS, host)
	baseReport.ScanID = newScanID()
	baseReport.BuildCommit = buildCommit
	baseReport.GOARCH = runtime.GOARCH
	baseReport.Profile = string(profile)
	baseReport.Privilege = privilegeLevel()
	baseReport.ScanTime = start.UTC()
	baseReport.SensitiveEvidence = *includeSensitive
	baseReport.ContentPack = packInfo
	stamp := baseReport.ScanTime.Format("20060102T150405.000000000Z")
	base := fmt.Sprintf("corvus_report_%s_%s", stamp, baseReport.ScanID[:8])
	jsonPath := filepath.Join(*outDir, base+".json")
	htmlPath := filepath.Join(*outDir, base+".html")
	checkpoint := scanCheckpoint{
		base: baseReport, jsonPath: jsonPath, htmlPath: htmlPath,
		started: start, packReady: packReady, selected: moduleSet, registry: registry,
	}
	if err := checkpoint.save(results, allFindings, scope); err != nil {
		stopMonitor()
		<-monitorDone
		fmt.Fprintf(stderr, "[!] report checkpoint failed: %v\n", err)
		return 1
	}
	console.status("Report checkpoint: " + jsonPath)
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
			finding.RecommendedActions = core.ActionsForFinding(finding)
			valid = append(valid, finding)
			allFindings = append(allFindings, finding)
			console.finding(finding)
		}
		res.Findings = valid
		res.FindingCount = len(valid)
		if res.Err != nil {
			if res.Status == core.StatusFailed {
				console.error(fmt.Sprintf("%s: %v", res.Status, res.Err))
			} else {
				console.warning(fmt.Sprintf("%s: %v", res.Status, res.Err))
			}
		}
		fmt.Fprintf(stdout, "  [i] %d finding(s), status=%s\n\n", len(valid), res.Status)
		results = append(results, res)
		selectedDone++
		message := fmt.Sprintf("Scan steps: %d/%d collectors processed (%.0f%%); %s=%s",
			selectedDone, selectedTotal, 100*float64(selectedDone)/float64(selectedTotal), scanner.Name(), res.Status)
		switch res.Status {
		case core.StatusFailed:
			console.error(message)
		case core.StatusPartial:
			console.warning(message)
		default:
			console.status(message)
		}
		if err := checkpoint.save(results, allFindings, scope); err != nil {
			stopMonitor()
			<-monitorDone
			fmt.Fprintf(stderr, "[!] report checkpoint failed: %v\n", err)
			return 1
		}
		if ctx.Err() != nil {
			for _, pending := range registry[scannerIndex+1:] {
				results = append(results, pendingResult(moduleSet, pending.Name(), runtime.GOOS))
			}
			break
		}
	}
	stopMonitor()
	<-monitorDone

	core.SortFindings(allFindings)
	chains := core.Correlate(allFindings)
	if len(chains) > 0 {
		correlationResult := core.Result{
			Scanner: "correlation_engine", Status: core.StatusSuccess,
			StartedAt: time.Now().UTC(),
		}
		for _, chain := range chains {
			if validationErr := chain.Validate(); validationErr == nil {
				chain.RecommendedActions = core.ActionsForFinding(chain)
				allFindings = append(allFindings, chain)
				correlationResult.Findings = append(correlationResult.Findings, chain)
				console.finding(chain)
			}
		}
		correlationResult.FindingCount = len(correlationResult.Findings)
		results = append(results, correlationResult)
		core.SortFindings(allFindings)
	}

	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	assessment := core.Assess(results, packReady, ctx.Err() != nil)
	rep := baseReport
	rep.Duration = time.Since(start).Seconds()
	rep.Verdict = assessment.Verdict
	rep.Coverage = assessment.Coverage
	for _, result := range results {
		if result.Metrics != nil && result.Metrics.FileScan != nil {
			metrics := result.Metrics.FileScan
			scope.FileRoots = core.ScopeCounts{Discovered: metrics.RootsConfigured,
				Attempted: metrics.RootsAttempted, Unavailable: metrics.RootsUnavailable}
		}
	}
	rep.ScanScope = scope
	rep.Complete = assessment.Complete
	rep.ExecutionStatus = "finished"
	if ctx.Err() != nil {
		rep.ExecutionStatus = "stopped"
	}
	rep.Cancelled = baseCtx.Err() != nil
	rep.TimedOut = timedOut
	rep.ResourceThrottleEvents = int(resourceThrottleEvents.Load())
	rep.StopReason = scanStopReason(ctx, baseCtx)
	rep.Collectors = results
	rep.Findings = allFindings
	if err := rep.WriteJSON(jsonPath); err != nil {
		fmt.Fprintf(stderr, "[!] JSON report failed: %v\n", err)
		return 1
	}
	if err := rep.WriteHTML(htmlPath); err != nil {
		fmt.Fprintf(stderr, "[!] HTML report failed: %v\n", err)
		return 1
	}
	summary := fmt.Sprintf("Scan run %s | Scan steps: %d/%d | Assessment: %s | Collector completion: %.0f%% (source coverage, not scan progress)",
		rep.ExecutionStatus, selectedDone, selectedTotal, rep.Verdict, rep.Coverage)
	switch rep.Verdict {
	case core.VerdictCompromised, core.VerdictLikelyCompromised:
		console.error(summary)
	case core.VerdictSuspiciousActivity, core.VerdictLimitedVisibility:
		console.warning(summary)
	default:
		console.status(summary)
	}
	fmt.Fprintf(stdout, "  JSON: %s\n  HTML: %s\n", jsonPath, htmlPath)
	return scanExitCode(rep.Cancelled, rep.Complete)
}

func fullScanPreflight(goos string, diagnostic bool, privilege string, requireSigned, packReady bool) error {
	if goos != "windows" || diagnostic {
		return nil
	}
	if privilege != "elevated" {
		return errors.New("full Windows scan requires Administrator privileges; open an elevated PowerShell and run again (diagnostic -modules runs remain available)")
	}
	if requireSigned && !packReady {
		return errors.New("full Windows scan requires a verified signed content pack; run -verify-sigpack after checking the adjacent sigpack directory")
	}
	return nil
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

func scanStopReason(ctx, baseCtx context.Context) string {
	switch {
	case errors.Is(context.Cause(ctx), errResourcePressure):
		return "resource_pressure"
	case errors.Is(context.Cause(ctx), errResourceMonitorUnavailable):
		return "resource_monitor_unavailable"
	case errors.Is(context.Cause(ctx), context.DeadlineExceeded):
		return "timeout"
	case baseCtx.Err() != nil:
		return "user_cancel"
	default:
		return ""
	}
}

func defaultOutputDir(goos, localAppData string) (string, error) {
	if goos != "windows" {
		return ".", nil
	}
	base := strings.TrimSpace(localAppData)
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("LOCALAPPDATA is unavailable or invalid; pass -o with a private report directory")
	}
	return filepath.Join(base, "Corvus", "reports"), nil
}
