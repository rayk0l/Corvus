---
name: detection-change
description: Use when implementing or reviewing Corvus findings, detectors, EvidenceClass/RiskLevel/confidence choices, correlations, remediation text, or report wording. Holds the claim-discipline wording gate, correlation gate, remediation/report gates and validation steps.
---

# Detection Change

## Core Contract

Use one semantic model only:

```text
Observed Fact -> Interpretation -> Confidence -> Security Implication
```

| Stage | Required meaning |
|---|---|
| Observed Fact | Endpoint or source data directly observed by the collector. |
| Interpretation | Qualified meaning of the fact. `EvidenceClass` is the canonical machine-readable representation; narrative may elaborate but must not create a parallel or conflicting taxonomy. |
| Confidence | Strength of support for the interpretation. |
| Security Implication | `RiskLevel`/severity, assessment eligibility, correlation eligibility, and the `Assess()` verdict pipeline. |

`EvidenceClass`, `RiskLevel`, confidence, and verdict remain distinct. Use the
existing values and pipeline; do not add another enum or taxonomy. Do not use
severity as proof, confidence as impact, or `EvidenceClass` as a verdict. Never
describe inference as direct observation.

This contract always governs title, description, details/evidence, remediation,
correlation narrative, and final report summaries.

## Before Editing

1. Inspect the finding producer, callers, tests, report rendering, correlation
   consumers, and relevant sibling-platform implementation.
2. Write the directly observed fact without inferred verbs or intent.
3. State the qualified interpretation and choose its existing `EvidenceClass`.
4. Set confidence from the strength, specificity, provenance, and limitations
   of the supporting observation.
5. Set `RiskLevel` for severity independently from confidence and class.
6. Confirm assessment and correlation eligibility through the existing
   `EvidenceClass` and `Assess()` behavior.
7. Record at least one plausible benign explanation and check existing trusted
   signature, installer, and allowlist suppressions.
8. Keep evidence fields minimal and privacy-safe.

For each finding also answer: what additional evidence would strengthen or
weaken the interpretation? `EvidenceClass` values that affect assessment
(`CONFIRMED_INDICATOR`, `MALICIOUS_BEHAVIOR`, `FORENSIC_TRACE`) require a
source locator (`core.Finding.HasSourceLocator`); otherwise `Validate()` drops
the finding and the collector becomes partial. `DefaultEvidenceClass` never
returns an assessment class: set the class explicitly.

Do not create a detector from intuition alone. Ground it in documented OS
behavior, deterministic evidence, representative fixtures, controlled
scenarios, or validated lab/field evidence.

## Wording Gate

The terms `downloaded`, `fetched`, `spawned`, `loaded`, `executed successfully`,
`outbound`, `C2`, `exfiltrated`, `persistence established`, `payload`, and
`malicious` require an observation supporting that exact claim. Syntax,
configuration, a reference, a socket snapshot, or list membership must be
stated exactly as such.

Use these conceptual distinctions exactly:

```text
PowerShell command line references network retrieval method versus downloaded payload
established TCP peer IP matched local threat-intelligence set versus known C2
certutil -urlcache + certutil socket, mshta URL + mshta socket, bitsadmin /transfer + bitsadmin socket may be two sensor views of one action
```

Use the left-hand observation unless independent evidence supports the
stronger right-hand interpretation. The first two contrast supportable observations with stronger unsupported
claims. The third prevents two collectors observing one action from being
treated as independent confirmation.

## Correlation Gate

Multiple findings may not be independent. Different collectors are not
automatically independent. Temporal proximity alone does not establish
independence or causality. Count does not create certainty.

Correlation can increase certainty only when both the relationship and
independence justify it. Before changing correlation:

1. Identify the shared entity, behavior, and event-time semantics.
2. Decide whether each input is an independent source or another sensor view of
   the same action.
3. Explain why the combination is materially stronger than each input.
4. Define plausible benign combinations and deduplication behavior.
5. Specify the resulting `EvidenceClass`, `RiskLevel`, confidence, assessment
   eligibility, and narrative without changing their meanings.
6. Do not raise confidence merely because multiple heuristics or findings are
   present.

Every correlation change must include both a positive regression test and a
benign/negative regression test.

The rule table in `internal/core/correlator.go` is currently empty on purpose;
`TestCorrelationRulesMatchProducerSemantics` guards it. A new rule must satisfy
this gate and update that test.

## Remediation Gate

Make remediation proportional to `EvidenceClass` and confidence. Weak
observations should recommend verification, evidence preservation, or further
investigation. Destructive recommendations such as delete, terminate,
quarantine, block, or mutate configuration are forbidden for weak heuristics,
`ANOMALY`, `EXPOSURE`, `POSTURE`, `CONTEXT`, and unsupported inference,
regardless of confidence.

## Report Gate

Reports must separate assessment, supporting evidence, uncertainty/coverage,
posture/exposure/context, and recommended next actions. Prefer
`NO_INDICATORS_DETECTED` over `CLEAN`. Neither guarantees endpoint safety or
complete initial-access visibility.

## Validation Gate

For detector and report changes, add when practical:

- a positive test proving the intended observation and classification;
- a benign/negative test proving the most plausible false positive does not
  trigger or is conservatively classified;
- wording/report assertions when user-visible claims change.

Confirm collector failure, cancellation, timeout, unsupported, and partial
results retain truthful status and coverage. Missing visibility must not become
a reassuring negative assessment.

Review evidence for privacy before completion. Prefer presence, metadata, or a
minimal redacted excerpt over secret values, credentials, full private command
history, or unrelated personal data.

## Final Review

- Observed fact and interpretation are visibly separate.
- `EvidenceClass`, `RiskLevel`, confidence, and verdict each answer only their
  own question.
- Titles, details, remediation, correlations, and summaries make no stronger
  claim than the evidence supports.
- False-positive behavior, positive/benign tests, failure/coverage, and
  privacy-safe evidence have been considered and verified where applicable.
