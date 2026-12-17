---
name: live-endpoint-assessment
description: Use when Corvus is run on a real or suspected-compromised endpoint during incident response, or when interpreting a Corvus report from one - run order, evidence custody, reading verdict/coverage/findings, and deciding next responder actions.
---

# Live Endpoint Assessment

Corvus is read-only, but running it is still activity on the evidence. Decide
the order before touching the host.

## Before the scan

1. Authorization and scope confirmed by the endpoint owner.
2. Order of volatility: if memory or volatile state will be acquired with a
   dedicated tool, do that first. Corvus's own processes change the live
   process and network tables.
3. Use a verified package: record `corvus.exe`, `yara.exe` and manifest
   SHA-256; run `corvus.exe -verify-sigpack` offline.
4. Write output off the endpoint disk where possible: `-o <removable or
   collection path>`. The Windows default is `%LOCALAPPDATA%\Corvus\reports`
   on the endpoint itself.
5. Run elevated (non-elevated full scans stop at preflight). Keep
   `-include-sensitive-evidence` off unless the case needs raw command text
   and the owner accepts the privacy impact.
6. Note the scan start time and operator so Corvus's own footprint (4688,
   Prefetch, `wevtutil`/`powershell`/`yara` children) can be separated from
   attacker activity.

## Reading the report

1. Execution status first: `finished`, `stopped` or `unfinished`. An
   unfinished checkpoint is not a negative result.
2. Coverage and per-collector status: failed, partial, unsupported and
   timed-out collectors are blind spots. `LIMITED_VISIBILITY` means the
   absence of findings proves little.
3. Verdict is driven only by `CONFIRMED_INDICATOR`, `MALICIOUS_BEHAVIOR` and
   `FORENSIC_TRACE`. `ANOMALY`, `EXPOSURE`, `POSTURE` and `CONTEXT` are leads and
   hygiene, not compromise.
4. For each strong finding, go to its source locator (path + sha256, event log
   + record ID, registry key/value, PID + start time) and verify it on the
   source. Check the benign explanation before escalating.
5. Several findings may be one action seen by two collectors; the correlation
   engine has no active rules, so linking is the responder's analysis. Use
   process identity, paths and time semantics (`time_semantics` fields: cache
   snapshot time is not event time) explicitly.
6. `NO_INDICATORS_DETECTED` is not "clean".

## After the scan

- Hash and store raw JSON/HTML in the case evidence store, never in the repo.
- Next actions follow evidence strength: verify, preserve, collect more
  (full event logs, memory, disk image) before any containment. Containment
  is an operator decision outside Corvus.
- A false positive or missed detection found during the case becomes a
  fixture and a `detection-change` / `fp-calibration-baseline` task, with the
  customer data reduced to a synthetic sample.

Describe findings with claim discipline: what was observed, how it was
interpreted, how confident, what remains unknown.
