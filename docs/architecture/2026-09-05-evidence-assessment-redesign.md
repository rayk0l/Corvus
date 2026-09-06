# Evidence and Assessment Redesign

Date: 2026-09-05
Status: Adopted for Phase 0

## Context

The previous Corvus verdict model treated almost every non-INFO finding as evidence that the endpoint was suspicious. That mixed fundamentally different concepts:

- attacker evidence;
- historical forensic traces;
- anomalies needing context;
- exposed services or sensitive material;
- security hardening gaps;
- neutral investigative context.

This created a product-level false-positive risk. A normal endpoint could become `SUSPICIOUS` because RDP was enabled, an SSH key existed, a risky browser extension was installed, an ISO/VHD file was present, or another non-compromise condition was reported.

The product direction now defines Corvus as an offline endpoint compromise assessment and first-response tool. Its assessment must answer whether evidence supports compromise, not whether the endpoint has any security issue at all.

## Decision

### Separate three dimensions

Every finding carries:

1. `Risk` — severity/impact if the condition is true;
2. `Confidence` — confidence in the observation/detection;
3. `EvidenceClass` — what the observation means for compromise assessment.

`EvidenceClass` values:

- `CONFIRMED_INDICATOR`
- `MALICIOUS_BEHAVIOR`
- `FORENSIC_TRACE`
- `ANOMALY`
- `EXPOSURE`
- `POSTURE`
- `CONTEXT`

Only the first three may independently influence the threat assessment.

### Fail-safe defaults

Existing collectors receive module-level defaults during migration. `INFO` findings default to `CONTEXT`. Unknown/new modules default to `ANOMALY`, so a new collector cannot accidentally become verdict-bearing merely because an agent forgot to design its semantics.

High-specificity findings may override their module default. Phase 0 explicitly promotes known-malicious file hash matches and curated known-malicious browser extension IDs to `CONFIRMED_INDICATOR`.

### Assessment states

The old `CLEAN` / `SUSPICIOUS` language is replaced by:

- `COMPROMISED`
- `LIKELY_COMPROMISED`
- `SUSPICIOUS_ACTIVITY`
- `NO_INDICATORS_DETECTED`
- `INCONCLUSIVE`

`NO_INDICATORS_DETECTED` is intentionally narrower than `CLEAN` and does not claim endpoint safety.

`VerdictClean` and `VerdictSuspicious` remain temporary code aliases for source compatibility, but serialized output uses the new values.

### Conservative initial thresholds

Phase 0 uses explicit provisional thresholds in `internal/core/verdict.go`. These thresholds are not treated as scientifically calibrated. They exist to make semantics explicit while a clean-host and controlled-attack validation corpus is built.

Future threshold changes require measured evidence, not intuition.

### Correlation cleanup

Two weak rules are removed in Phase 0:

- credential-material presence + suspicious network must not be described as credential theft;
- generic packer heuristic + generic network signal must not be promoted into an attack chain.

Correlation should increase meaning only when the combined observations form a defensible attacker story.

### Report schema

The report schema becomes `3.0` because each finding now serializes `evidence_class` and assessment values change.

The top report summary emphasizes evidence meaning:

- confirmed indicators;
- malicious behaviors;
- forensic traces;
- supporting observations.

Risk severity remains visible on individual findings.

## Non-goals

Phase 0 does not:

- calibrate thresholds against a representative endpoint corpus;
- add Sigma ingestion;
- implement event-time normalization/timeline;
- redesign every collector rule;
- convert all historical findings to perfect per-kind classifications;
- remove Linux/macOS implementations;
- complete sigpack lifecycle hardening.

Those tasks follow after the semantic boundary is established.

## Migration rules

When touching an existing detection:

1. decide whether its module default is semantically correct;
2. override `EvidenceClass` only when the individual detection differs materially from the module default;
3. add a benign/negative test when practical;
4. do not use `CONFIRMED_INDICATOR` for generic reputation, heuristics, permissions, ports, file extensions, or configuration state;
5. keep posture/exposure/context visible and actionable without allowing them to manufacture a compromise assessment.

## Acceptance criteria

Phase 0 is successful when:

- a complete scan containing only posture/exposure/context/anomaly findings can return `NO_INDICATORS_DETECTED`;
- incomplete negative scans still return `INCONCLUSIVE`;
- high-specificity confirmed evidence can still return `COMPROMISED` even with incomplete coverage;
- meaningful malicious behavior can return `SUSPICIOUS_ACTIVITY` or `LIKELY_COMPROMISED` according to explicit thresholds;
- weak removed correlations are protected by negative regression tests;
- report output clearly distinguishes evidence meaning from severity.
