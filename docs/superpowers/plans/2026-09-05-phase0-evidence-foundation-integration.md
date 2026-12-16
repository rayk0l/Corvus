# Phase 0 Evidence Foundation Integration Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Integrate the adopted Phase 0 evidence-class, assessment, collector-override, and report-schema foundation from the sparse overlay into the testable repository root.

**Architecture:** Add `EvidenceClass` as the semantic dimension between findings and assessment, retain existing collectors through conservative module defaults, and apply only the explicit browser/file/event-log overrides adopted by the Phase 0 design. Update assessment, correlation, report, and CLI consumers as one schema boundary while keeping release tooling, third-party content policy, OpenCode configuration, licensing, and the subsequent collector-calibration batches outside this plan.

**Tech Stack:** Go 1.25, standard library, existing Corvus collector/report packages, Windows build-tagged event-log tests, PowerShell 5.1 verification.

**Spec:** `corvus-product-foundation-v3-overlay/docs/architecture/2026-09-05-evidence-assessment-redesign.md` (copied to `docs/architecture/2026-09-05-evidence-assessment-redesign.md` by Task 7)

## Global Constraints

- Do not create another evidence model or add collectors.
- Preserve offline scanning and the current read-only collector boundary.
- `ANOMALY`, `EXPOSURE`, `POSTURE`, and `CONTEXT` cannot independently create a compromise assessment.
- Preserve `VerdictClean` and `VerdictSuspicious` only as source aliases; serialized output uses the schema 3 assessment names.
- Do not modify `LICENSE`; the MIT-to-proprietary transition requires a separate explicit owner/legal decision.
- Do not modify third-party source status or mark any content `approved`.
- Do not integrate `internal/contentpolicy`, `cmd/contentaudit`, sigpack changes, packaging changes, native-YARA CI, or the YARA version rollback in this plan.
- Do not integrate `.opencode/**` in this plan; its read-only permission policy needs a separate configuration review.
- Use `apply_patch` for manual edits and preserve unrelated work.
- Use TDD: run each new or replaced test against the pre-change implementation and observe the expected failure before changing production code.
- Do not create a Git commit unless the owner explicitly requests one. Each task ends at a review checkpoint.

---

### Task 1: Isolate the Sparse Overlay From Go Package Discovery

**Files:**
- Create: `corvus-product-foundation-v3-overlay/go.mod`
- Modify locally: `.git/info/exclude`

**Interfaces:**
- Consumes: The untracked sparse overlay at `corvus-product-foundation-v3-overlay/`.
- Produces: A preserved local source tree that root `go list ./...`, `go test ./...`, and `go vet ./...` do not traverse.

- [ ] **Step 1: Reproduce recursive package discovery failure**

Run:

```powershell
go list ./...
```

Expected: FAIL while traversing packages below `corvus-product-foundation-v3-overlay`, because the sparse overlay lacks root-only package siblings and contains two invalid `corvus/internal/core` test imports.

- [ ] **Step 2: Add a nested staging module boundary**

Create `corvus-product-foundation-v3-overlay/go.mod` with exactly:

```go
module corvus.local/product-foundation-v3-overlay

go 1.25.0
```

This is staging metadata only. Do not alter or delete the reviewed overlay source files.

- [ ] **Step 3: Keep the staging overlay out of repository status**

Append this exact anchored entry to `.git/info/exclude` if it is not already present:

```gitignore
/corvus-product-foundation-v3-overlay/
```

- [ ] **Step 4: Verify the module boundary**

Run:

```powershell
$packages = @(go list ./...)
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($packages -match 'product-foundation-v3-overlay') { throw 'overlay leaked into root package discovery' }
git status --short
```

Expected: root package discovery succeeds, no package contains `product-foundation-v3-overlay`, and Git status does not list the staging overlay.

- [ ] **Step 5: Review checkpoint**

Confirm only the nested staging `go.mod` and local exclude changed. Do not commit staging metadata.

---

### Task 2: Integrate Evidence Classes and Finding Validation

**Files:**
- Create: `internal/core/evidence.go`
- Create: `internal/core/evidence_test.go`
- Modify: `internal/core/finding.go`
- Modify: `internal/core/registry.go`

**Interfaces:**
- Consumes: Existing `core.Finding`, `core.RiskLevel`, `core.NewFinding`, and `core.SortFindings` APIs.
- Produces: `type EvidenceClass string`, seven evidence constants, `EvidenceClass.Valid() bool`, `EvidenceClass.AffectsThreatAssessment() bool`, `DefaultEvidenceClass(module string) EvidenceClass`, and required `Finding.EvidenceClass` JSON serialization.

- [ ] **Step 1: Add the failing evidence-model tests**

Apply the reviewed tests from `corvus-product-foundation-v3-overlay/internal/core/evidence_test.go` to `internal/core/evidence_test.go`. Ensure they cover these exact expectations:

```go
if got := DefaultEvidenceClass("security_config_scanner"); got != EvidencePosture {
	t.Fatalf("security config class = %s, want %s", got, EvidencePosture)
}

f := NewFinding("unknown_scanner", RiskHigh, "unknown", "unknown module")
if f.EvidenceClass != EvidenceAnomaly {
	t.Fatalf("unknown module class = %s, want %s", f.EvidenceClass, EvidenceAnomaly)
}

info := NewFinding("process_scanner", RiskInfo, "audit", "context only")
if info.EvidenceClass != EvidenceContext {
	t.Fatalf("INFO class = %s, want %s", info.EvidenceClass, EvidenceContext)
}
```

- [ ] **Step 2: Run the test and verify it fails**

Run:

```powershell
go test ./internal/core -run 'TestDefaultEvidenceClass|TestNewFinding' -count=1
```

Expected: FAIL to compile because `EvidenceClass`, `DefaultEvidenceClass`, or `Finding.EvidenceClass` does not exist.

- [ ] **Step 3: Add the evidence-class implementation**

Create `internal/core/evidence.go` from the reviewed overlay implementation. Preserve these exact public values:

```go
const (
	EvidenceConfirmedIndicator EvidenceClass = "CONFIRMED_INDICATOR"
	EvidenceMaliciousBehavior  EvidenceClass = "MALICIOUS_BEHAVIOR"
	EvidenceForensicTrace      EvidenceClass = "FORENSIC_TRACE"
	EvidenceAnomaly            EvidenceClass = "ANOMALY"
	EvidenceExposure           EvidenceClass = "EXPOSURE"
	EvidencePosture            EvidenceClass = "POSTURE"
	EvidenceContext            EvidenceClass = "CONTEXT"
)
```

Only confirmed indicators, malicious behavior, and forensic traces return true from `AffectsThreatAssessment`. Unknown modules default to anomaly. INFO findings default to context.

- [ ] **Step 4: Add evidence class to findings and ordering**

Update `Finding` and `NewFinding` in `internal/core/finding.go`:

```go
EvidenceClass EvidenceClass `json:"evidence_class"`
```

`NewFinding` must set `DefaultEvidenceClass(module)`, override INFO to `EvidenceContext`, and `Validate` must reject an invalid or empty class. Update `SortFindings` in `internal/core/registry.go` to order by `evidencePriority` before risk, module, and title.

- [ ] **Step 5: Run focused tests**

Run:

```powershell
gofmt -w internal/core/evidence.go internal/core/evidence_test.go internal/core/finding.go internal/core/registry.go
go test ./internal/core -run 'TestDefaultEvidenceClass|TestFindingValidation|TestInfoFinding|TestNewFinding|TestSort' -count=1
```

Expected: PASS.

- [ ] **Step 6: Review checkpoint**

Inspect the four-file diff. Confirm existing keyed `Finding` literals remain source-compatible and no collector logic changed.

---

### Task 3: Integrate Assessment States and Conservative Gating

**Files:**
- Modify: `internal/core/verdict.go`
- Modify: `internal/core/verdict_test.go`

**Interfaces:**
- Consumes: `Finding.EvidenceClass`, `EvidenceClass.AffectsThreatAssessment`, existing `Result` coverage/status fields.
- Produces: `NO_INDICATORS_DETECTED`, `SUSPICIOUS_ACTIVITY`, `LIKELY_COMPROMISED`, `COMPROMISED`, and `INCONCLUSIVE` assessment states with provisional explicit thresholds.

- [ ] **Step 1: Replace verdict tests before production code**

Apply the reviewed test cases from the overlay and retain existing coverage tests. The required negative test is:

```go
func TestAssessPostureDoesNotBecomeThreatVerdict(t *testing.T) {
	posture := NewFinding("security_config_scanner", RiskCritical, "Firewall disabled", "host firewall is disabled")
	posture.Confidence = 100
	got := Assess([]Result{{Scanner: "security_config_scanner", Required: true, Status: StatusSuccess, Findings: []Finding{posture}}}, true, false)
	if got.Verdict != VerdictNoIndicators {
		t.Fatalf("posture finding changed threat assessment: %+v", got)
	}
}
```

Also require a critical confirmed indicator to produce `COMPROMISED`, a high-confidence process behavior to produce `SUSPICIOUS_ACTIVITY`, and incomplete negative coverage to produce `INCONCLUSIVE`.

- [ ] **Step 2: Run the tests and verify semantic failure**

Run:

```powershell
go test ./internal/core -run TestAssess -count=1
```

Expected: FAIL because the old assessment treats the critical posture finding as suspicious and does not define the new assessment names.

- [ ] **Step 3: Implement assessment gating**

Replace the old risk-only verdict loop with a `findingVerdict(f Finding) Verdict` helper. Preserve these exact thresholds:

```go
// CONFIRMED_INDICATOR
// CRITICAL and confidence >= 90: COMPROMISED
// HIGH or CRITICAL and confidence >= 80: LIKELY_COMPROMISED
// confidence >= 60: SUSPICIOUS_ACTIVITY

// MALICIOUS_BEHAVIOR
// correlation CRITICAL and confidence >= 80: LIKELY_COMPROMISED
// standalone CRITICAL and confidence >= 90: LIKELY_COMPROMISED
// confidence >= 70: SUSPICIOUS_ACTIVITY

// FORENSIC_TRACE
// HIGH or CRITICAL and confidence >= 75: SUSPICIOUS_ACTIVITY
```

Keep coverage calculation independent. If no threat-bearing finding wins and coverage is incomplete, return `INCONCLUSIVE`.

- [ ] **Step 4: Preserve source aliases without serializing old values**

Keep:

```go
VerdictClean      = VerdictNoIndicators
VerdictSuspicious = VerdictSuspiciousActivity
```

Do not retain `"CLEAN"` or `"SUSPICIOUS"` as serialized constant values.

- [ ] **Step 5: Verify assessment tests**

Run:

```powershell
gofmt -w internal/core/verdict.go internal/core/verdict_test.go
go test ./internal/core -run 'TestAssess|TestModuleSupported|TestProfilesExclude' -count=1
```

Expected: PASS.

- [ ] **Step 6: Review checkpoint**

Confirm severity, confidence, and evidence class remain separate and supporting classes cannot independently create a threat verdict.

---

### Task 4: Integrate the Adopted Correlation Cleanup

**Files:**
- Modify: `internal/core/correlator.go`
- Modify: `internal/core/correlator_test.go`

**Interfaces:**
- Consumes: Existing `Correlate([]Finding) []Finding` interface.
- Produces: The same interface without the two Phase 0-rejected weak chains.

- [ ] **Step 1: Add negative correlation regressions**

Add the two reviewed tests before changing rules:

```go
func TestCorrelateDoesNotTreatCredentialExposureAsCredentialTheft(t *testing.T) {
	cred := NewFinding("credential_scanner", RiskHigh, "SSH private key present", "existence only")
	cred.Confidence = 70
	net := NewFinding("network_scanner", RiskHigh, "Suspicious outbound connection", "behavioral network signal")
	net.Confidence = 85
	for _, got := range Correlate([]Finding{cred, net}) {
		if got.Risk == RiskCritical || got.Title == "Attack Chain: Credential Theft + Suspicious Network" {
			t.Fatalf("credential exposure was promoted into unsupported theft chain: %+v", got)
		}
	}
}
```

Add the equivalent reviewed negative for generic `file.packed` plus `network.user_path_connection`.

- [ ] **Step 2: Verify the old rules fail the tests**

Run:

```powershell
go test ./internal/core -run 'TestCorrelateDoesNot' -count=1
```

Expected: FAIL because the old credential-theft and packed-network rules still fire.

- [ ] **Step 3: Remove only the two rejected rules**

Delete `Credential Theft + Suspicious Network` and `Packed Binary + Network Activity` from `correlationRules`. Do not redesign the five remaining rules in this foundation plan; the approved semantic-remediation correlation batch handles them with additional negative tests.

- [ ] **Step 4: Verify all correlation tests**

Run:

```powershell
gofmt -w internal/core/correlator.go internal/core/correlator_test.go
go test ./internal/core -run TestCorrelate -count=1
```

Expected: PASS.

- [ ] **Step 5: Review checkpoint**

Confirm no replacement correlation was added and correlation findings still validate under the new evidence model.

---

### Task 5: Integrate Explicit Collector Evidence Overrides

**Files:**
- Modify: `internal/collectors/browser/scanner.go`
- Create: `internal/collectors/browser/scanner_test.go`
- Modify: `internal/collectors/filescan/scanner.go`
- Modify: `internal/collectors/filescan/scanner_test.go`
- Modify: `internal/collectors/eventlog/authparse.go`
- Modify: `internal/collectors/eventlog/authparse_test.go`
- Modify: `internal/collectors/eventlog/scanner_windows.go`
- Modify: `internal/collectors/eventlog/scanner_windows_test.go`

**Interfaces:**
- Consumes: Existing collector APIs and Task 2 evidence constants.
- Produces: Explicit `CONFIRMED_INDICATOR` overrides for curated browser IDs and exact malicious SHA-256 matches; explicit event-log forensic/anomaly/behavior classifications from the adopted design.

- [ ] **Step 1: Apply collector tests with corrected imports**

Apply the reviewed overlay tests to the root before production changes. Correct both invalid imports to:

```go
import "github.com/rayk0l/corvus/internal/core"
```

The required assertions include:

```go
if got[0].EvidenceClass != core.EvidenceConfirmedIndicator {
	t.Fatalf("evidence class=%s want %s", got[0].EvidenceClass, core.EvidenceConfirmedIndicator)
}
```

for curated malicious browser IDs and exact hash findings, plus the event-ID classification table for 4625, 4720, 4732, 7045, 104, and 1102.

- [ ] **Step 2: Run focused tests and verify failure**

Run:

```powershell
go test ./internal/collectors/browser ./internal/collectors/filescan ./internal/collectors/eventlog -count=1
```

Expected: FAIL because current collector findings still inherit old/default semantics instead of the explicit adopted classes.

- [ ] **Step 3: Implement browser and exact-hash overrides**

Set:

```go
f.EvidenceClass = core.EvidenceConfirmedIndicator
```

only on the curated known-malicious browser-ID branch and exact SHA-256 IOC branch. Generic browser permissions, strings, YARA matches, and PE heuristics must not receive this override.

- [ ] **Step 4: Implement event-log overrides**

Use the existing `mkF` helper to assign:

```go
case 4625, 4720, 7045:
	f.EvidenceClass = core.EvidenceForensicTrace
case 4732:
	f.EvidenceClass = core.EvidenceAnomaly
case 104, 1102:
	f.Kind = "eventlog.log_cleared"
	f.EvidenceClass = core.EvidenceMaliciousBehavior
```

Keep the existing explicit promotion of path-qualified HIGH Event 7045 findings to malicious behavior and explicit PowerShell token findings to forensic trace. These provisional classifications are the audited baseline; calibration is outside this integration plan.

- [ ] **Step 5: Integrate cross-platform authentication classifications**

Apply the reviewed `authparse.go` changes so brute-force and sudo traces are forensic traces, successful login after failures is malicious behavior, and INFO context remains context.

- [ ] **Step 6: Verify collector tests and imports**

Run:

```powershell
gofmt -w internal/collectors/browser/scanner.go internal/collectors/browser/scanner_test.go internal/collectors/filescan/scanner.go internal/collectors/filescan/scanner_test.go internal/collectors/eventlog/authparse.go internal/collectors/eventlog/authparse_test.go internal/collectors/eventlog/scanner_windows.go internal/collectors/eventlog/scanner_windows_test.go
git grep -n '"corvus/internal/core"' -- internal/collectors/eventlog
if ($LASTEXITCODE -eq 0) { throw 'invalid module import remains' }
go test ./internal/collectors/browser ./internal/collectors/filescan ./internal/collectors/eventlog -count=1
```

Expected: invalid-import grep finds nothing and all focused tests pass.

- [ ] **Step 7: Review checkpoint**

Confirm no new detector, pattern, feed, or collector was introduced and no third-party content status changed.

---

### Task 6: Integrate Report Schema 3 and CLI Terminology

**Files:**
- Modify: `internal/report/report.go`
- Modify: `internal/report/html_data.go`
- Modify: `internal/report/html_body.go`
- Modify: `internal/report/html_css.go`
- Modify: `internal/report/report_test.go`
- Modify: `cmd/corvus/main.go`
- Modify: `cmd/corvus/main_test.go`

**Interfaces:**
- Consumes: New assessment constants and `Finding.EvidenceClass`.
- Produces: Report schema `3.0`, evidence-oriented report counts/order, evidence labels, new assessment labels, and CLI `Assessment:` terminology.

- [ ] **Step 1: Apply report tests before report implementation**

Apply the reviewed overlay report tests. Require schema `3.0`, all five assessment styles, visible evidence-class labels, and counts for confirmed indicators, malicious behaviors, forensic traces, and supporting observations.

- [ ] **Step 2: Add a CLI rendering regression**

Add this focused test to `cmd/corvus/main_test.go` with `bytes`, `strings`, and `github.com/rayk0l/corvus/internal/core` imports as needed:

```go
func TestPrintFindingIncludesEvidenceClass(t *testing.T) {
	f := core.NewFinding("process_scanner", core.RiskHigh, "Encoded PowerShell", "test")
	f.Confidence = 80
	var out bytes.Buffer
	printFindingTo(&out, f)
	if !strings.Contains(out.String(), "[Malicious behavior]") {
		t.Fatalf("output omitted evidence class: %q", out.String())
	}
}
```

- [ ] **Step 3: Run tests and verify failure**

Run:

```powershell
go test ./internal/report ./cmd/corvus -count=1
```

Expected: FAIL because the current report uses schema 2.0/risk counters/old verdict labels and CLI findings omit the evidence label.

- [ ] **Step 4: Integrate schema and view-model changes**

Set `SchemaVersion: "3.0"`. Add evidence counters to `htmlData` and `moduleGroup`, group supporting classes together, and order groups by evidence priority before severity. Map the assessment labels exactly:

```go
VerdictNoIndicators:       "No indicators"
VerdictSuspiciousActivity: "Suspicious activity"
VerdictLikelyCompromised:  "Likely compromised"
VerdictCompromised:        "Compromised"
VerdictInconclusive:       "Inconclusive"
```

- [ ] **Step 5: Integrate HTML and CLI wording**

Apply the reviewed HTML so each finding shows `EvidenceClass.Label()`, the summary cards show evidence meaning, and the no-finding text explicitly avoids a clean-host guarantee. Change CLI finding output to include the evidence label and final output from `Verdict:` to `Assessment:`.

- [ ] **Step 6: Verify report and CLI tests**

Run:

```powershell
gofmt -w internal/report/report.go internal/report/html_data.go internal/report/html_css.go internal/report/report_test.go cmd/corvus/main.go cmd/corvus/main_test.go
go test ./internal/report ./cmd/corvus -count=1
```

Expected: PASS.

- [ ] **Step 7: Review checkpoint**

Confirm raw finding severity remains visible, evidence meaning is separate, and no HTML path describes `NO_INDICATORS_DETECTED` as proof that the endpoint is clean.

---

### Task 7: Track the Adopted Evidence Documentation

**Files:**
- Create: `docs/architecture/2026-09-05-evidence-assessment-redesign.md`
- Create: `docs/product/product-doctrine.md`
- Create: `docs/product/evidence-model.md`
- Create: `docs/product/collector-map.md`

**Interfaces:**
- Consumes: The adopted overlay documentation and the integrated code semantics.
- Produces: Tracked source-of-truth documents for evidence terminology, migration rules, collector defaults, and acceptance criteria.

- [ ] **Step 1: Add the four reviewed documents**

Copy their reviewed text exactly from:

```text
corvus-product-foundation-v3-overlay/docs/architecture/2026-09-05-evidence-assessment-redesign.md
corvus-product-foundation-v3-overlay/docs/product/product-doctrine.md
corvus-product-foundation-v3-overlay/docs/product/evidence-model.md
corvus-product-foundation-v3-overlay/docs/product/collector-map.md
```

Do not add `current-state.md`, `roadmap.md`, release/content documents, `opencode-workflow.md`, `AGENTS.md`, or the replacement README in this plan because those files claim release/content/OpenCode capabilities outside this integration scope.

- [ ] **Step 2: Verify terminology against code**

Run:

```powershell
git grep -n -E 'CONFIRMED_INDICATOR|MALICIOUS_BEHAVIOR|FORENSIC_TRACE|ANOMALY|EXPOSURE|POSTURE|CONTEXT' -- docs/architecture/2026-09-05-evidence-assessment-redesign.md docs/product/evidence-model.md internal/core/evidence.go
git grep -n -E 'NO_INDICATORS_DETECTED|SUSPICIOUS_ACTIVITY|LIKELY_COMPROMISED|COMPROMISED|INCONCLUSIVE' -- docs/product/evidence-model.md internal/core/verdict.go
```

Expected: every evidence class and assessment state appears in both implementation and its semantic documentation.

- [ ] **Step 3: Review checkpoint**

Confirm documentation describes the Phase 0 baseline as provisional and does not claim that collector calibration or release readiness is complete.

---

### Task 8: Run Integrated Verification and Review

**Files:**
- Verify all files changed by Tasks 1-7.

**Interfaces:**
- Consumes: The integrated Phase 0 foundation.
- Produces: Fresh evidence that focused tests, broad tests, race tests, vet, formatting, schema checks, and CGO-disabled cross-builds succeed together.

- [ ] **Step 1: Run formatting and diff checks**

Run:

```powershell
$unformatted = @(gofmt -l .)
if ($unformatted.Count) { $unformatted; throw 'gofmt required' }
git diff --check
```

Expected: no unformatted files and no whitespace errors.

- [ ] **Step 2: Run focused semantic tests**

Run:

```powershell
go test ./internal/core ./internal/collectors/browser ./internal/collectors/filescan ./internal/collectors/eventlog ./internal/report ./cmd/corvus -count=1
```

Expected: PASS.

- [ ] **Step 3: Run broad tests and vet**

Run:

```powershell
go test ./... -count=1
go vet ./...
go test -race ./... -count=1
```

Expected: all commands exit 0.

- [ ] **Step 4: Run CGO-disabled target builds**

Run:

```powershell
$targets = @(
  @{ GOOS='windows'; GOARCH='amd64'; Out='corvus.exe' },
  @{ GOOS='linux'; GOARCH='amd64'; Out='corvus-linux-amd64' },
  @{ GOOS='linux'; GOARCH='arm64'; Out='corvus-linux-arm64' },
  @{ GOOS='darwin'; GOARCH='amd64'; Out='corvus-darwin-amd64' },
  @{ GOOS='darwin'; GOARCH='arm64'; Out='corvus-darwin-arm64' }
)
foreach ($target in $targets) {
  $env:CGO_ENABLED = '0'
  $env:GOOS = $target.GOOS
  $env:GOARCH = $target.GOARCH
  $out = Join-Path $env:TEMP $target.Out
  go build -trimpath -o $out ./cmd/corvus
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  Remove-Item -LiteralPath $out -Force
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
```

Expected: all five targets build and temporary outputs are removed.

- [ ] **Step 5: Check schema and stale serialized terminology**

Run:

```powershell
git grep -n -E '"CLEAN"|"SUSPICIOUS"|SchemaVersion: "2\.0"' -- '*.go'
if ($LASTEXITCODE -eq 0) { throw 'stale serialized assessment terminology remains' }
```

Expected: no stale serialized values remain. Deprecated Go identifier aliases are allowed.

- [ ] **Step 6: Request semantic and general code review**

Use a read-only detection reviewer to verify evidence class, confidence, benign cases, and assessment influence. Then use a general reviewer to inspect regressions, schema compatibility, sensitive data, and missing tests. Resolve Critical and Important findings before considering the plan complete.

- [ ] **Step 7: Inspect final repository state**

Run:

```powershell
git status --short
git diff --stat
git diff -- internal/core internal/collectors/browser internal/collectors/filescan internal/collectors/eventlog internal/report cmd/corvus docs/architecture docs/product
```

Expected: only intended Phase 0 integration files and this plan are visible; the staging overlay is excluded locally; `LICENSE`, content status, release tooling, YARA scripts, CI, and `.opencode` are unchanged.

- [ ] **Step 8: Review checkpoint**

Report exact command results and unresolved reviewer findings. Do not commit, package, publish, or push without a separate explicit request.
