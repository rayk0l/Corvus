# Corvus Agent Guide

Corvus is a portable, offline-capable endpoint compromise assessment and
first-response product. It asks: does this endpoint show evidence of
compromise, what likely happened, what supports that, how complete is our
visibility, and where should the responder look next? It must stay useful
when the endpoint is isolated and normal telemetry is missing or untrusted.
Favor evidence quality and useful next actions over alert or collector count.
Keep work model/vendor agnostic.

Before non-trivial work read `README.md`, `docs/product/product-doctrine.md`,
`docs/product/evidence-model.md`, `docs/product/collector-map.md`, and the
relevant code and tests.

## Boundaries

- Windows matures first; Linux and macOS are strategic first-class platforms
  whose claims must match implementation and validation.
- Assessment and collection are read-only and offline. Collectors make no
  network calls and never mutate the endpoint; no containment or destructive
  response in collectors.
- Endpoint safety: start child processes only by absolute system path
  (`collectorutil.SystemCommand`), pass endpoint-derived paths through
  `pathguard.Check` before opening them, and run only read-only queries.
- Failed, timed-out, partial, unsupported and unavailable-content conditions
  stay visible. Missing coverage never becomes a reassuring negative result.
- Licensing is undecided: `LICENSE` is MIT while the product direction is
  proprietary. Follow the interim rules in
  `docs/product/licensing-decision.md`; do not change `LICENSE` or ship
  community YARA content. An agent cannot approve releases, licences or
  third-party content.
- Keep reports, customer evidence, secrets, signing material, caches, release
  artifacts and private detection content out of source control.

## Semantic Contract

```text
Observed Fact -> Interpretation (EvidenceClass) -> Confidence -> Security Implication (RiskLevel, Assess verdict)
```

`EvidenceClass`, `RiskLevel`, confidence and verdict are distinct; the values
and pipeline in `internal/core/` are the source of truth. Do not add another
enum or taxonomy. Never describe an inference as an observation: claims such
as `downloaded`, `executed`, `C2`, `malicious` need an observation supporting
that exact claim. Different collectors are not automatically independent.
Remediation is proportional to class and confidence. Details live in the
`detection-change` skill.

## Build And Test

```bash
gofmt -l $(git ls-files '*.go')
go vet ./...                       # also with GOOS=linux and GOOS=darwin
go vet -tags yara ./...            # also with GOOS=linux
go test ./... -count=1
go build ./cmd/corvus              # Windows: scripts/build.bat [yara|package]
```

Report what was executed versus only cross-compiled.

## Skills

Project skills live in `.claude/skills/<name>/SKILL.md` (read by Claude Code
and OpenCode; other agents can open the file directly). Load the matching
skill before the work:

| Skill | When |
|---|---|
| `detection-change` | findings, detectors, classes, correlation, remediation or report wording |
| `collector-endpoint-safety` | new collector; exec, file/registry/log access, errors, timeouts, privacy |
| `ioc-content-governance` | `sigpack/tp`, YARA, IOC lists, `iocupdate`, `cmd/sigpack` |
| `cross-platform-verification` | OS-suffixed files, build tags, platform claims |
| `pilot-release-packaging` | builds, packaging, signing, sidecar, deployment ACLs |
| `fp-calibration-baseline` | thresholds/confidence calibration, clean-host or pilot measurement |
| `commit-scope-check` | before commit, PR or merge |
| `live-endpoint-assessment` | running Corvus during incident response or reading its report |

## Repository Map

- `cmd/corvus/` - scanner CLI and orchestration
- `cmd/sigpack/` - local content pack tooling
- `cmd/pilotzip/`, `cmd/pilotmetrics/` - Windows pilot packaging and
  counts-only pilot report reduction
- `cmd/baseline/`, `internal/baseline/` - clean-host baseline aggregation,
  pinned to report schema 3.1; it rejects current reports by design
- `internal/core/` - findings, evidence classes, source locators,
  assessment, coverage, and correlation (no active rules)
- `internal/collectors/` - endpoint collection and detection
- `internal/collectorutil/` - helpers shared by collectors: process identity,
  IOC loading, path heuristics, system commands
- `internal/profiles/` - Windows user-profile inventory and offline NTUSER.DAT
  reads
- `internal/pathguard/` - decides whether an endpoint-derived path may be
  opened without leaving the local machine
- `internal/wintrust/` - Authenticode verification (Windows) and stubs
- `internal/powershellsyntax/` - narrow PowerShell syntax recognition
- `internal/report/` - JSON and self-contained HTML reports
- `internal/sigpack/` - local content pack loading and validation
- `internal/iocupdate/` - network-capable content retrieval and processing;
  must not be called from core scan execution
- `scripts/` - build, pilot packaging, YARA toolchain, locale validation
- `docs/product/` - active product and semantic contracts
- `docs/architecture/` - technical designs, which may describe target state
- `docs/operations/`, `docs/validation/` - build, local-data, pilot and
  validation protocols
- `docs/review/` - point-in-time reviews; findings may already be resolved

## Git Safety

Preserve unrelated work. Do not rewrite history, force-push, or delete tracked
production content unless explicitly requested and separately approved before
the destructive action.
