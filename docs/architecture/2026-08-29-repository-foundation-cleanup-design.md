# Repository Foundation Cleanup Design

Date: 2026-08-29
Status: Approved design

## Context

Corvus currently mixes durable source code, generated scan output, local
working notes, archived implementation material, build products, and release
content in one checkout. This makes the repository hard to understand and
makes destructive cleanup commands unsafe.

The inspected checkout has these relevant properties:

- 43 tracked files are modified and 14 source/config paths are untracked.
- The working changes pass the full Go test, vet, race, and cross-build matrix.
- `sigpack/` contains 1,777 tracked files and about 25.64 MiB in the current
  commit, mostly third-party community YARA content.
- The root contains generated reports, executables, caches, session notes,
  `dist/`, an ignored `legacy-python/` archive, and sensitive scan reports.
- `.gitignore` ignores every Markdown file except `README.md`, which hides
  legitimate documentation as well as local notes.
- There is no `.gitattributes`; line-ending warnings and `gofmt -l` output
  show that the checkout lacks a stable text policy.
- `internal/iocupdate` is implemented and tested but has no production caller.
- `docs/generate_doc.js` generates documentation for the obsolete Python and
  Nuitka implementation and is not part of the current Go product.

## Goals

- Make the repository root contain only durable project inputs.
- Preserve all current working source changes before moving or deleting files.
- Give public documentation, local notes, build scripts, source code, test
  fixtures, generated output, and release content explicit boundaries.
- Remove real IOC and community YARA content from the source repository.
- Publish versioned, signed, independently verifiable sigpack artifacts.
- Connect the existing update engine through the sigpack tooling rather than
  giving the offline scanner an update/network responsibility.
- Establish LF line endings and clean diffs across supported development hosts.
- Remove the existing sigpack payload from Git history while the repository
  has very little shared history.
- Leave a clean clone that passes the complete test and build matrix.

## Non-Goals

- Changing collector detection logic or security verdict behavior.
- Replacing existing IOC feed parsers unless a failing integration test proves
  that a parser blocks artifact production.
- Adding an online update path to the `corvus` scanner binary.
- Retaining generated reports or binaries in the source repository.
- Rewriting the remote repository without a separate final human approval.

## Target Layout

```text
corvus/
|-- .github/              CI and release workflows
|-- cmd/
|   |-- corvus/           offline scanner
|   `-- sigpack/          update, build, sign, and verify CLI
|-- internal/             application packages
|-- docs/
|   |-- architecture/     public architecture and decisions
|   `-- operations/       build, release, and sigpack procedures
|-- scripts/              build and toolchain scripts
|-- testdata/             small deterministic integration fixtures
|-- .gitattributes
|-- .gitignore
|-- go.mod
|-- go.sum
|-- LICENSE
`-- README.md
```

The source tree will not contain a production `sigpack/`, duplicate
`yara_rules/`, generated reports, executables, distribution folders, caches,
session transcripts, or the Python implementation archive.

Ongoing private working notes may use a single ignored `.local/` directory.
Material that must be retained but is not a project input belongs in a dated
archive outside the repository checkout.

## Repository Policies

### Public and Local Documentation

Tracked Markdown is allowed by default. Public architecture, operations, and
release documentation lives under `docs/`. Session transcripts, agent scratch
work, temporary plans, and endpoint reports are ignored by explicit path or
filename patterns rather than by a global `*.md` rule.

The obsolete Node DOCX generator and its package files move to the external
archive because their content describes the legacy Python/Nuitka product. They
must not remain under public `docs/`.

### Generated Output

Build output goes to ignored `dist/` or a temporary directory outside the
checkout. Scanner output goes to a caller-selected output directory and remains
ignored if the caller chooses the repository. Executables are release artifacts
and are never tracked.

### Text Normalization

The repository adds this baseline policy:

```gitattributes
* text=auto eol=lf
*.go text eol=lf
*.bat text eol=crlf
*.ps1 text eol=crlf
*.woff2 binary
```

Normalization happens in a dedicated commit after all existing working changes
have been captured. That commit contains no behavior changes. `gofmt -l .` must
produce no output after normalization.

## Sigpack Architecture

### Source Repository Boundary

The repository retains:

- `internal/sigpack` manifest, signing, and verification code.
- `internal/iocupdate` feed retrieval and normalization code.
- `cmd/sigpack` as the only production entry point for updating and publishing
  content.
- Small deterministic fixtures under `testdata/` or package-local `testdata/`.

The repository removes:

- Production IOC files.
- Community YARA collections.
- The duplicate top-level `yara_rules/` directory.
- Generated production manifests tied to removed content.

### CLI Responsibilities

`cmd/sigpack` exposes explicit commands:

- `update`: fetch enabled feeds into a fresh staging directory.
- `build`: create a canonical manifest for staged content.
- `sign`: sign the canonical manifest with an externally supplied Ed25519 key.
- `verify`: enforce closed-manifest hashes and signature policy.
- `keygen`: development/operator helper; private keys remain outside the repo.

The commands may share internal implementation, but command parsing and exit
codes must make each lifecycle step unambiguous. Existing unshipped flag-only
behavior does not require a compatibility layer.

### Artifact Data Flow

1. `sigpack update` creates a new staging directory and never mutates a
   previously published pack in place.
2. Enabled public feeds and configured keyed feeds are fetched through
   `internal/iocupdate`.
3. Missing optional API keys produce explicit skipped results and no network
   request. A configured feed failure prevents publication.
4. Normalized content is written below `tp/` in staging.
5. `sigpack build` creates a deterministic manifest from canonical paths and
   file hashes.
6. `sigpack sign` uses a private key supplied outside Git and CI logs.
7. `sigpack verify` reopens the staged pack and enforces signature, hash,
   regular-file, path-containment, and closed-manifest checks.
8. Release automation creates `corvus-sigpack-<version>.zip` and a SHA-256
   checksum. The same inputs must produce the same archive contents.
9. The offline scanner discovers an explicitly supplied pack or a pack beside
   the executable, verifies it, and exposes only verified content to collectors.

The scanner never downloads content. Binary and sigpack releases remain
independently versioned artifacts so content can be updated without rebuilding
the scanner.

## Migration Plan

### Phase 1: Preserve Current Development

Create an inventory of modified, untracked, and ignored material before any
move or deletion. Record hashes for external archive inputs.

Capture the working source in the smallest set of logical, green commits. The
expected boundaries are core/CLI/report behavior, platform collectors, sigpack
trust tooling, and CI/build integration. Tightly coupled files stay together;
no artificial split may create a commit that fails its covering tests.

Only intended files are staged. Existing unrelated changes are never reverted.

### Phase 2: Archive and Local Cleanup

Create a dated sibling archive outside the repository. Preserve:

- `legacy-python/`.
- Valuable session and planning notes.
- The obsolete DOCX generator and its package metadata.
- Sensitive `SecurityScanReports/` content.

Verify the archive file inventory and hashes before deleting or moving the
source copies. Delete reproducible reports, caches, `dist/`, `corvus.exe`, and
`test-report.exe`. Endpoint reports and private notes must never be committed.

### Phase 3: Normalize Repository Inputs

Replace the broad ignore rules with explicit generated/local patterns. Add
`.gitattributes`, normalize line endings in one dedicated commit, run `gofmt`
where required, and verify that the resulting diff contains no behavior change.

Move durable build scripts under `scripts/`. Remove the one-off `cmd/tmpgen`
program unless an active, documented generation workflow consumes it. Update
public documentation to describe the current Go CLI and release process.

### Phase 4: Extract Sigpack Content

Add tested `cmd/sigpack` lifecycle commands and release automation. Produce and
verify a real artifact before removing tracked production content. Replace any
tests that depend on the repository's production pack with small fixtures.

Remove production `sigpack/`, duplicate `yara_rules/`, and stale generated
manifest files from the source tree. Verify that a downloaded release pack works
with the scanner using both explicit and executable-adjacent discovery.

### Phase 5: Verify the New Foundation

Run all acceptance checks in the working checkout and in a new clone. Inspect
the root layout and tracked file inventory. No cleanup phase advances while its
verification is failing.

### Phase 6: Rewrite History

Create local backup refs that preserve the pre-rewrite commits. Remove the
production sigpack and duplicate YARA paths from all rewritten refs. Perform the
rewrite in an isolated clone, expire unreachable objects only in the disposable
verification clone, and repeat the full acceptance matrix.

Remote history is changed only after reporting the rewritten commit map and
obtaining explicit human approval for the required force-push. Collaborators
must re-clone or reset to the rewritten history. If approval is withheld, the
source cleanup remains valid but old sigpack blobs remain in remote history.

## Error Handling and Rollback

- No untracked or ignored source file is deleted based only on `.gitignore`.
- Archive verification precedes local deletion.
- Every migration phase ends in a green commit and can be reverted independently.
- Sigpack publication uses staging and never overwrites a known-good artifact.
- A failed feed, manifest build, signature, checksum, test, race run, cross-build,
  or clean-clone check blocks publication and history rewrite.
- Pre-rewrite backup refs remain local until the remote rewrite and a fresh
  clone are verified.
- Force-push is never automatic and requires explicit approval at execution time.

## Verification and Acceptance

The cleanup is complete only when all of the following are true:

- `git status --short` is empty in the source checkout.
- The repository root matches the target layout and contains no generated or
  private material.
- `git ls-files sigpack/tp/yara/community` produces no output.
- `git ls-files` contains no executable, endpoint report, session transcript,
  legacy Python archive, or production content pack.
- `gofmt -l .` produces no output.
- `git diff --check` succeeds.
- `go test ./... -count=1` succeeds.
- `go vet ./...` succeeds.
- `go test -race ./... -count=1` succeeds on the supported race host.
- CGO-disabled Windows amd64, Linux amd64/arm64, and Darwin amd64/arm64 builds
  succeed.
- Sigpack update/build/sign/verify integration tests pass without real network
  dependencies.
- A signed release pack is accepted by the scanner.
- Corrupted, unsigned-when-required, path-escaping, symlinked, and
  manifest-extra content packs are rejected.
- The release archive has a published SHA-256 checksum and is reproducible from
  the same normalized inputs.
- The checks pass in a fresh clone of the final refs.
- Before and after history sizes and commit mappings are recorded for review.

## Security Considerations

The external archive can contain endpoint data and private working material and
must not be placed under the repository or uploaded as a public CI artifact.
Signing private keys remain outside Git and are masked in automation. Network
access belongs only to explicit sigpack update workflows. The scanner remains
read-only and offline-first, and collectors receive content only after complete
pack verification.
