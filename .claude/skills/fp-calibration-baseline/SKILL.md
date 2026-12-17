---
name: fp-calibration-baseline
description: Use when calibrating Corvus thresholds, confidence or EvidenceClass to reduce false positives, or when collecting clean-host or pilot measurements with cmd/baseline or cmd/pilotmetrics.
---

# False-Positive Calibration and Baselines

## Calibrating a detector

1. Start from a concrete benign case (fixture or documented OS behavior), not
   from a count of alerts.
2. Change the smallest thing: class, confidence or an allowlist condition,
   following `detection-change`. Lowering a class is often more honest than
   suppressing the finding.
3. Add the benign fixture as a negative test next to the positive test.
4. Never tune by hiding coverage gaps or failures.

## Measurement tools

- `cmd/baseline` follows `docs/validation/clean-host-baseline.md`. It is pinned
  to report schema 3.1 and commit `1a037e6`; it rejects current (3.4) reports
  by design. Measuring the current build needs a new protocol version.
- `cmd/pilotmetrics` reduces pilot reports to counts only.

## Data handling

Raw reports, manifests, salts and host notes stay outside the repository (or
in ignored `.local/`). Only a sanitized aggregate may be proposed for Git, after
checking it for hostnames, usernames, IPs, command lines, paths and scan IDs.
