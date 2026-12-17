# Corvus Evidence Model

Status: Active semantic contract

## Why this exists

Severity answers “how bad would this condition be?”. It does not answer “does this prove compromise?”. Corvus therefore models **risk**, **confidence**, and **evidence class** separately.

## Evidence classes

### `CONFIRMED_INDICATOR`

High-specificity evidence that can support a definitive compromise assessment when confidence is high. Examples: a file hash matching a curated known-malicious hash, or another equally specific indicator with strong provenance.

Use sparingly. A generic IP/domain reputation match, heuristic, permission set, open port, or suspicious filename is normally not definitive enough.

### `MALICIOUS_BEHAVIOR`

Observed behavior that is consistent with attacker execution, persistence, command-and-control, defense evasion, or another attack technique. Examples: encoded PowerShell in suspicious context, a LOLBin process with an observed external socket, log clearing, or a high-quality correlated attack chain.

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
- `LIMITED_VISIBILITY` (displayed as “Görünürlük sınırlı”): no threat-bearing finding satisfies an assessment threshold, but visibility is insufficient because content is unavailable, the scan stopped early, or a required collector was partial or failed. Historical `INCONCLUSIVE` reports remain readable.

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

## Default class

A finding whose producer does not set a class gets a module default
(`core.DefaultEvidenceClass`). The default is fail-safe: no module default may
affect the assessment.

- `INFO` findings -> `CONTEXT`
- credential and port findings -> `EXPOSURE`
- security config, certificate store, vulnerability inventory -> `POSTURE`
- USB -> `CONTEXT`
- every other module, including unknown ones -> `ANOMALY`

`CONFIRMED_INDICATOR`, `MALICIOUS_BEHAVIOR` and `FORENSIC_TRACE` are never
defaults. A detector whose observation justifies one of them must set it
explicitly, next to the evidence that supports it. The current example is an
exact SHA-256 match to the local hash indicator list. Browser-extension ID
matches stay `ANOMALY` because the embedded ID list has no recorded provenance.

## Correlation rule

Correlation may promote supporting observations into a threat interpretation only when a rule has a defensible attacker story. Do not correlate two weak observations merely to manufacture severity.

There are currently no active correlation rules. The two former host-level rules (System log clear + disabled security control; System log clear + confirmed file indicator) never fired in production, because they required a `MALICIOUS_BEHAVIOR` log-clear finding while the producer emits `ANOMALY`. They were removed rather than re-enabled: their inputs share no entity and no comparable event time, the benign combination is common, and a confirmed file indicator already drives the verdict on its own. Entity-linked attack stories remain suspended until individual rules satisfy exact linkage, class/confidence, dependence, and wording gates.

## Identity and time semantics

Report schema `3.1` introduced, and the current schema `3.4` keeps, optional canonical fields for `process_id`,
`process_start_time`, `process_name`, `executable_path`, `observed_at`,
`raw_observation_id`, and unavailable process metadata. Absence means the
collector did not establish that value; it must not be replaced with a guessed
or sentinel identity.

`detected_at` is when Corvus created the finding. `observed_at` is when the
collector observed the source state. A process start time identifies process
instance metadata and is not the time that command-line behavior occurred. A
Network `observed_at` value describes a TCP-table snapshot, never socket
creation time.

A process instance is linkable only through the same positive numeric PID and
the same observed process start time, with compatible source observation time.
PID-only, basename-only, path-only, and missing-time comparisons are
indeterminate. The same PID with a different start time is not linked because
it represents PID reuse.

`raw_observation_id` is opaque and scan-local. Findings sharing it were derived
from one collector observation and are not independent corroboration. Findings
linked to the same process instance may also be dependent views; linkage does
not by itself establish causality or increase confidence.

JSON retains collector-specific detail keys for compatibility. The HTML report
renders `detected_at` and the canonical identity fields once, suppressing legacy
display aliases such as `pid`, `process`, `exe_path`, and `process_path` when
their canonical value is available.

Process and Network collection report an incomplete collector result when
required process metadata cannot be read or process identity cannot be
bracketed safely. Findings collected before that condition are retained;
metadata loss must not become a successful negative assessment.

## Source locators

A source locator points from a finding back to the exact source it was
observed in, so a responder can verify it. It is a pointer, not an
interpretation, and carries no severity or confidence.

A finding has a locator when it carries any of: `raw_observation_id`,
`executable_path`, `process_id`, or one of the `details` keys `path`, `paths`,
`sha256`, `registry_key`, `thumbprint`, `source_log` with a non-empty value
(`internal/core/locator.go`).

`Finding.Validate()` requires a locator for every class that may affect the
assessment (`CONFIRMED_INDICATOR`, `MALICIOUS_BEHAVIOR`, `FORENSIC_TRACE`).
Supporting classes are not required to carry one, though collectors add them
where the source is known. A finding that fails validation is dropped with a
warning, and the collector result becomes `partial` with assessment coverage
marked insufficient: dropped evidence is a coverage gap, never a clean result.
Reports produced before this rule (the schema 3.1 baseline inputs) are read
with `Finding.ValidateShape()`, which applies every other check.

Collector-specific locator details:

- `file_scanner`: `path`; `sha256`, `size_bytes`, `modified_at` on content
  matches when hashing succeeded; `yara_namespace` on YARA matches;
  `indicator_list` on hash-list matches.
- `eventlog_scanner` (Windows): `raw_observation_id` as
  `<channel>:<event id>:<EventRecordID>`; aggregated 4625 findings add
  `sample_record_ids`, grouped 7045 findings add `record_ids`.
- `eventlog_scanner` (Linux/macOS): `source_log` names the log files read or
  the exact journal/unified-log query.
- `ps_history_scanner`: `path` and 1-based `line` of the first matching line;
  `occurrences` may span several history files.
- `amcache_scanner`: `registry_key`, `value_name`, `sid`, and `hive_file` when
  NTUSER.DAT was parsed offline. BAM/DAM findings add `bam_timestamp`, the
  value's leading FILETIME, whose layout is community-documented rather than
  published by Microsoft.
- `certificate_store_scanner`: Windows `thumbprint` (SHA-1 of the DER
  encoding); Unix unknown-root findings add `sample_sha256` aligned with
  `sample`.
- `dns_scanner`: `observed_at` is the resolver-cache snapshot time, not the
  lookup time; IOC matches add `indicator_list`.
- `network_scanner`: IOC and Tor-list matches add `indicator_list`.
- `port_scanner`: `observed_at` is the listening-socket snapshot time;
  `process_id`, and `process_start_time` only when the start precedes the
  snapshot.
- `memory_scanner`: `observed_at` is the end of the region walk (Windows) or
  the `/proc/<pid>/maps` read (Linux) for the canonical PID, with the same
  start-time binding rule.
- `security_config_scanner` (Windows registry checks): `registry_key`,
  `value_name`, `value_data`.
- `service_scanner` (macOS): launchd staging-path findings add the plist
  `path`.

For every new correlation rule document:

- the independent evidence sources;
- why the combination is materially stronger than either input;
- plausible benign combinations;
- required confidence/severity;
- a positive and negative regression test.
