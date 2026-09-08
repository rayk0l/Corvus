# Corvus Evidence Model

Status: Active semantic contract

## Why this exists

Severity answers “how bad would this condition be?”. It does not answer “does this prove compromise?”. Corvus therefore models **risk**, **confidence**, and **evidence class** separately.

## Evidence classes

### `CONFIRMED_INDICATOR`

High-specificity evidence that can support a definitive compromise assessment when confidence is high. Examples: a file hash matching a curated known-malicious hash, or another equally specific indicator with strong provenance.

Use sparingly. A generic IP/domain reputation match, heuristic, permission set, open port, or suspicious filename is normally not definitive enough.

### `MALICIOUS_BEHAVIOR`

Observed behavior that is consistent with attacker execution, persistence, command-and-control, defense evasion, or another attack technique. Examples: encoded PowerShell in suspicious context, LOLBin outbound activity, log clearing, or a high-quality correlated attack chain.

### `FORENSIC_TRACE`

Historical evidence that suspicious execution/activity occurred, such as execution artifacts or historical event evidence. A trace may be highly useful without proving that the activity is still active.

### `ANOMALY`

Unusual or potentially risky state that needs context. Examples: a sideloaded extension with broad permissions or a suspicious file format in a staging directory. An anomaly is not a threat verdict by itself.

### `EXPOSURE`

Attack surface or sensitive material that could increase impact or attacker opportunity. Examples: exposed services or credential-material presence. Exposure is important for remediation, but its existence is not evidence that an attacker used it.

### `POSTURE`

Security configuration or hardening condition. Examples: firewall disabled, RDP enabled, BitLocker disabled, weak certificates, CVE/inventory findings. Posture belongs in an action plan, not the compromise verdict.

### `CONTEXT`

Neutral or low-signal investigative context such as USB history/inventory. Context can become meaningful when correlated with stronger evidence.

## Assessment influence

Only these classes can independently affect the compromise assessment:

- `CONFIRMED_INDICATOR`
- `MALICIOUS_BEHAVIOR`
- `FORENSIC_TRACE`

`ANOMALY`, `EXPOSURE`, `POSTURE`, and `CONTEXT` remain visible but cannot independently turn a completed endpoint assessment into `SUSPICIOUS_ACTIVITY`.

## Assessment states

- `COMPROMISED`: a confirmed indicator satisfies the highest confidence and severity threshold.
- `LIKELY_COMPROMISED`: strong confirmed-indicator or malicious-behavior evidence satisfies a likely-compromise threshold.
- `SUSPICIOUS_ACTIVITY`: threat-bearing evidence satisfies a suspicious-activity threshold without reaching a stronger state.
- `NO_INDICATORS_DETECTED`: the assessment is complete and no threat-bearing finding satisfies an assessment threshold. This does not guarantee that the endpoint is clean or safe.
- `INCONCLUSIVE`: no threat-bearing finding satisfies an assessment threshold, but the assessment is incomplete because content is unavailable, the scan timed out, or a required collector was partial or failed.

Incomplete coverage does not downgrade a stronger assessment when threat-bearing evidence satisfies one of the thresholds below.

## Current assessment thresholds

The current implementation deliberately starts conservative:

- critical confirmed indicator, confidence >= 90 -> `COMPROMISED`;
- high/critical confirmed indicator, confidence >= 80 -> `LIKELY_COMPROMISED`;
- otherwise, confirmed indicator, confidence >= 60 -> `SUSPICIOUS_ACTIVITY`;
- critical malicious behavior, confidence >= 90 -> `LIKELY_COMPROMISED`;
- non-INFO malicious behavior, confidence >= 70 -> `SUSPICIOUS_ACTIVITY`;
- high/critical forensic trace, confidence >= 75 -> `SUSPICIOUS_ACTIVITY`.

Correlation origin grants no additional assessment authority. A correlation finding follows its evidence class, risk, and confidence thresholds exactly like any other finding.

These numbers are provisional. They must eventually be calibrated from clean-host and controlled-attack corpora rather than intuition.

## Migration defaults

Existing collectors are being migrated without requiring every finding to change at once. `INFO` findings default to `CONTEXT`; non-INFO module defaults are conservative:

- Prefetch, Amcache, PowerShell history -> `FORENSIC_TRACE`
- attack-vector and browser heuristics -> `ANOMALY`
- credential and port findings -> `EXPOSURE`
- security config, certificate store, vulnerability inventory -> `POSTURE`
- USB -> `CONTEXT`
- other detector modules -> `MALICIOUS_BEHAVIOR`

High-specificity detections should override the module default explicitly. Current examples include known-malicious file hashes and curated malicious browser-extension IDs.

## Correlation rule

Correlation may promote supporting observations into a threat interpretation only when a rule has a defensible attacker story. Do not correlate two weak observations merely to manufacture severity.

Current factual host-level correlations are classified as `ANOMALY` and do not affect the compromise assessment. Entity-linked attack stories remain suspended until reliable identity or other linkage is available.

For every new correlation rule document:

- the independent evidence sources;
- why the combination is materially stronger than either input;
- plausible benign combinations;
- required confidence/severity;
- a positive and negative regression test.
