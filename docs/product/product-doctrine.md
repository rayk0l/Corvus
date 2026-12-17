# Corvus Product Doctrine

Status: Active product contract

## Product identity

Corvus is a **portable, offline-capable endpoint compromise assessment and first-response product**.

Its primary job is to answer:

> Does this endpoint show evidence of compromise, what likely happened, what supports that interpretation, how complete is our visibility, and where should the responder focus next?

The governing principle is **alarm değil anlam**.

## Intended use moment

Corvus is strongest when a device is suspected or an incident is already underway, the endpoint is isolated, EDR/SIEM telemetry is absent/incomplete/untrusted, or a responder needs a fast portable first view before deeper DFIR.

## Product boundaries today

Corvus is not currently a persistent EDR/XDR agent, real-time antivirus replacement, SIEM/fleet backend, generic vulnerability-management product, generic forensic collection framework, or automatic destructive remediation system.

These are scope/sequencing decisions, not a ban on future growth.

## Platform strategy

Windows is **first-to-maturity** because the current codebase and evidence surface let us validate the product thesis there fastest.

Linux and macOS remain strategic first-class targets. Their quality target is responder-value parity using native evidence—not identical collector names.
Their planned product form is an on-demand, offline responder scanner. Existing
collector code is experimental until platform-specific coverage and validation
support a release claim.

## Offline strategy

- pre-scan connected systems may prepare signed content;
- isolated endpoint scan works from local evidence + verified local content;
- optional post-scan tooling may enrich findings;
- external enrichment must be labeled separately from endpoint-observed evidence.

## Read-only now, response later

Read-only collection is a current trust property, not a permanent product ceiling. A future response plane may support explicit operator-approved actions, but must remain separate from detection and preserve auditability/evidence/rollback where practical.

## Feature value

A feature is valuable when it measurably improves evidence quality, detection coverage of a real blind spot, false-positive behavior, timeline reconstruction, attack-story correlation, coverage truthfulness, report actionability, platform responder value, safe enrichment, or safe response.

A feature is not valuable merely because another product has it or because it increases collector/rule count.

## Evidence before certainty

Severity does not prove compromise. Correlation does not create truth from two weak observations.

## Explainability

Meaningful findings should support two layers:

- plain language: what was observed, why it matters, what to do next;
- technical evidence: path/process/hash/command/event/time/IOC/source/confidence/correlation details as applicable.

## Claim discipline

Do not claim Corvus always identifies initial access or reconstructs the entire intrusion. Preferred claim:

> Corvus reconstructs the most defensible endpoint attack story supported by available evidence and explicitly shows uncertainty and missing visibility.

## Source direction

The intended direction is proprietary/closed source, but the licensing decision is pending: the repository currently carries an MIT `LICENSE` (see [Licensing decision record](licensing-decision.md)). Until it is resolved, public-facing material may explain behavior, trust boundaries, validation methodology, supported evidence sources, and synthetic/sample outputs without publishing proprietary implementation or curated private content.

Pricing, sales channels, editions, subscriptions, license tiers, and go-to-market strategy are intentionally outside this engineering doctrine unless the owner explicitly asks for them.
