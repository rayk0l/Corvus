# Corvus Agent Guide

Corvus is a portable, offline-capable endpoint compromise assessment and
first-response product. Favor evidence quality, explainability, attack
understanding, and useful next actions over alert, heuristic, or collector
count. Keep work model/vendor agnostic.

Read these before non-trivial work:

1. `README.md`
2. `docs/product/product-doctrine.md`
3. `docs/product/evidence-model.md`
4. `docs/product/collector-map.md`
5. relevant implementation, tests, and architecture documents

## North Star

Corvus asks:

> Does this endpoint show evidence of compromise, what likely happened, what
> supports that interpretation, how complete is our visibility, and where
> should the responder focus next?

The scanner must remain useful when an endpoint is isolated and normal
telemetry is unavailable, incomplete, or untrusted.

## Current Boundaries

- Windows is first-to-maturity. Linux and macOS remain strategic first-class
  platforms whose claims must match actual implementation and validation.
- Core endpoint assessment is offline-capable. Collectors must not introduce
  hidden network calls.
- Assessment and collection are read-only. Do not add endpoint mutation,
  containment, or destructive response behavior to collectors.
- Corvus is proprietary. Keep reports, customer evidence, secrets, signing
  material, caches, release artifacts, and private detection content out of
  source control.
- Failed, timed-out, partial, unsupported, and unavailable-content conditions
  must remain visible. Missing coverage cannot become a reassuring negative
  assessment.

## Semantic Contract

Use one semantic model only:

```text
Observed Fact -> Interpretation -> Confidence -> Security Implication
```

- **Observed Fact** is endpoint or source data directly observed by a
  collector. Preserve what the source actually showed.
- **Interpretation** is the qualified meaning of that fact. `EvidenceClass` is
  its canonical machine-readable representation. Narrative may elaborate on
  the interpretation, but must not create a parallel or conflicting taxonomy.
- **Confidence** is the strength of support for that interpretation.
- **Security Implication** is represented by `RiskLevel`/severity, assessment
  eligibility, correlation eligibility, and the `Assess()` verdict pipeline.

`EvidenceClass`, `RiskLevel`, confidence, and verdict are distinct. Do not add
another enum or taxonomy to restate any of them. Do not use severity as proof,
confidence as impact, or `EvidenceClass` as a verdict.

The existing `EvidenceClass` values and verdict pipeline in `internal/core/`
are the source of truth. Calibrate and audit them; do not reimplement them.
For each finding, ask:

- What exactly was observed?
- Which existing `EvidenceClass` is justified by the interpretation?
- How strong is the support, and what plausible benign explanation remains?
- May this class affect assessment or correlation?
- What additional evidence would strengthen or weaken the interpretation?

Never describe an inference as direct observation. This contract applies
permanently to finding titles, descriptions, details/evidence, remediation,
correlation narrative, and final report summaries.

## Claim Discipline

The terms `downloaded`, `fetched`, `spawned`, `loaded`, `executed successfully`,
`outbound`, `C2`, `exfiltrated`, `persistence established`, `payload`, and
`malicious` require an observation that supports that exact claim. Syntax,
configuration, a reference, a socket snapshot, or list membership must be
reported as exactly that rather than promoted into an event or conclusion.

Required conceptual distinctions:

```text
PowerShell command line references network retrieval method versus downloaded payload
established TCP peer IP matched local threat-intelligence set versus known C2
certutil -urlcache + certutil socket, mshta URL + mshta socket, bitsadmin /transfer + bitsadmin socket may be two sensor views of one action
```

Use the left-hand observation unless independent evidence supports the stronger
right-hand interpretation. The third example is a warning against treating
collector count as independent confirmation.

## Correlation Contract

Multiple findings may describe one action and may not be independent. Different
collectors are not automatically independent. Temporal proximity alone does not
establish independence or causality, and count does not create certainty.

Correlation can increase certainty only when the relationship between findings
and their independence justify it. Every correlation change must define:

- the entities and behavior that connect the findings;
- whether the inputs are independent observations or duplicate sensor views;
- why the combination is materially stronger than each input;
- plausible benign combinations and required time semantics;
- resulting evidence class, risk, confidence, assessment eligibility, and
  correlation narrative;
- positive and benign/negative regression tests.

## Remediation And Reports

Remediation must be proportional to `EvidenceClass` and confidence. Weak
observations should lead to verification, preservation, or further
investigation, never destructive recommendations. Do not recommend deletion,
termination, quarantine, blocking, or configuration mutation from a weak
heuristic, anomaly, exposure, posture issue, context item, or unsupported
inference.

Reports must separate assessment, supporting evidence, uncertainty/coverage,
supporting posture/exposure/context, and recommended next actions. Prefer
`NO_INDICATORS_DETECTED` over `CLEAN`; neither result guarantees that an endpoint
is safe or that initial access would always be visible.

## Detection Work Protocol

Load the `detection-change` skill when implementing or reviewing findings,
detectors, correlations, or report wording. For non-trivial work:

1. Inspect implementation, callers, tests, report and correlation consumers,
   and relevant sibling-platform code.
2. Define at least one plausible benign case before editing.
3. Prefer deterministic evidence, documented OS behavior, representative
   fixtures, controlled scenarios, or validated lab/field evidence over
   intuition.
4. Add a positive test and a benign/negative test when practical.
5. Verify failure, cancellation, timeout, unsupported, and partial-coverage
   behavior relevant to the change.
6. Keep evidence minimal and privacy-safe. Never read or report secret values
   when an existence check is sufficient.
7. Prefer the smallest coherent change, run focused tests before broader
   verification, and report only what was actually verified.

## Repository Map

- `cmd/corvus/` - scanner CLI and orchestration
- `cmd/sigpack/` - local content pack tooling
- `internal/core/` - findings, evidence classes, assessment, coverage, and
  correlation
- `internal/collectors/` - endpoint collection and detection
- `internal/report/` - JSON and self-contained HTML reports
- `internal/sigpack/` - local content pack loading and validation
- `internal/iocupdate/` - network-capable content retrieval and processing;
  must not be called from core scan execution
- `docs/product/` - active product and semantic contracts
- `docs/architecture/` - technical designs, which may describe target state

## Git Safety

Preserve unrelated work. Do not rewrite history, force-push, or delete tracked
production content unless explicitly requested and separately approved before
the destructive action.
