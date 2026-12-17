---
name: pilot-release-packaging
description: Use for Corvus builds, Windows pilot packaging, YARA sidecar provisioning, sigpack signing or verification, release hashes and deployment ACLs (scripts/build.bat, package-windows-pilot.ps1, setup-yara-toolchain.ps1, cmd/pilotzip).
---

# Pilot Release Packaging

Source of truth: `docs/operations/build.md` and
`docs/validation/windows-pilot.md`. Read both; this is the checklist.

## Before packaging

- Clean working tree on a named commit; `CORVUS_RELEASE_COMMIT` is its full
  SHA. Never package uncommitted work.
- Required environment: `CORVUS_VERSION` (major.minor.patch),
  `CORVUS_YARA_EXE`, `CORVUS_YARA_SOURCE_DIR`, `CORVUS_YARA_PROVENANCE`,
  `CORVUS_YARA_LICENSE`, `CORVUS_SIGPACK_SIGNING_KEY` (outside the repo),
  `CORVUS_SIGPACK_PUBLIC_KEY`; optional `CORVUS_RELEASE_OUTPUT`.
- Provenance JSON has `source_url`, `source_commit`, `version`,
  `license_spdx`, `sha256`, `license_sha256`.

## Packaging

- Only `scripts/build.bat package` (calls `package-windows-pilot.ps1`).
  Multi-platform packaging is out of pilot scope.
- The package contains the five curated YARA files, never community rules.
- Record scanner, `yara.exe`, manifest and archive SHA-256 values outside Git.

## Deployment checks

- Extract into an administrator-controlled folder; Users, Authenticated Users
  and Everyone must not be able to modify `corvus.exe`, `yara.exe` or `sigpack/`
  (`icacls`).
- `corvus.exe -verify-sigpack` offline before the first scan.
- Build output, keys, provenance files and reports never enter source control.

An agent can prepare and check; the owner runs signing and decides release.
