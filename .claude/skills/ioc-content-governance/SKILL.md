---
name: ioc-content-governance
description: Use when touching Corvus detection content - sigpack/tp IOC lists, curated or community YARA, string signatures, internal/iocupdate, cmd/sigpack, manifests or signing. Covers provenance, licensing, benign-entry tests and the human approval gate.
---

# IOC and Content Governance

Content is part of the trust boundary: a bad list entry produces findings on
every endpoint, and a bad licence ships with every package.

## Invariants

- `cmd/corvus` never downloads content. `internal/iocupdate` is the only
  network-capable code and runs outside scans.
- Scanners read only a verified `sigpack/` (`corvus.exe -verify-sigpack`);
  manifest paths are contained, regular files, closed-manifest enforced.
- Resource ceilings come from the scanner, never from the pack.
- Signing keys (`CORVUS_SIGPACK_SIGNING_KEY`) live outside the repository and
  never appear in logs or reports.

## Adding or updating content

1. Record the upstream source, commit/tag or digest, retrieval date and any
   filtering or transformation.
2. Identify the licence of every file. Community YARA under
   `sigpack/tp/yara/community/` carries Elastic License v2, DRL 1.1,
   CC BY-NC 4.0 and others; it stays out of releases until
   `docs/product/licensing-decision.md` is resolved. CC BY-NC content can
   never ship commercially.
3. Domain and IP lists: test that no well-known legitimate service (CDNs,
   major SaaS, OS update hosts, resolvers) is present. A list hit is "matched
   local list `tp/...`", not "known C2" (see `detection-change`).
4. Hash lists: validate format (lowercase hex, correct length) and dedupe.
5. Record list age; stale intel is a confidence limitation, not a silent pass.
6. Rebuild and re-verify the manifest with `cmd/sigpack`.

## Human gate

An agent may prepare, test and document content. It may not approve content
for release, change a licence, or mark third-party content releasable.
Ask the owner; if approval is unavailable, exclude the content.
