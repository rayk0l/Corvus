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
- `internal/iocupdate` limits HTTP bodies and decompressed ZIP bytes, but
  `internal/sigpack` has no manifest, file-count, per-file, or aggregate pack
  size ceilings.
- CI never selects the Windows `yara` build tag or exercises the CGO-enabled
  release packaging path that is delivered to Windows users.
- `docs/generate_doc.js` generates documentation for the obsolete Python and
  Nuitka implementation and is not part of the current Go product.

## Goals

- Make the repository root contain only durable project inputs.
- Preserve all current working source changes before moving or deleting files.
- Give public documentation, local notes, build scripts, source code, test
  fixtures, generated output, and release content explicit boundaries.
- Remove real IOC and community YARA content from the source repository.
- Publish versioned, signed, independently verifiable sigpack artifacts.
- Enforce scanner-controlled resource budgets while building, extracting, and
  verifying sigpack artifacts.
- Connect the existing update engine through the sigpack tooling rather than
  giving the offline scanner an update/network responsibility.
- Exercise the real CGO-enabled Windows/YARA package path in CI.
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

`keygen` must reject an output directory inside the repository checkout. This
is a defense-in-depth guard in addition to ignoring key file extensions.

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

### Resource Budgets

Pack limits are constants controlled by the scanner and sigpack tooling. They
must never be supplied or relaxed by the manifest being verified.

| Resource | Maximum |
|---|---:|
| Manifest bytes | 2 MiB |
| Manifest payload files | 4,096 |
| Filesystem entries below `tp/` | 8,192 |
| Individual payload file | 32 MiB |
| Aggregate payload bytes | 128 MiB |
| Encoded signature input | 1 KiB |

These defaults leave substantial room over the inspected pack: 1,777 payload
files, about 25.67 MiB aggregate content, about 15.75 MiB for the largest file,
and about 0.22 MiB for the manifest. Changing a ceiling requires an intentional
scanner release and recorded representative pack metrics.

`verify` must:

1. Read the manifest and signature through bounded readers.
2. In signature-required mode, verify the raw manifest signature before JSON
   allocation, payload traversal, or hashing.
3. Reject excessive manifest file counts after parsing.
4. Count actual filesystem entries and reject symlinks/non-regular payloads.
5. Check each `stat` size and an overflow-safe aggregate before opening files
   for hashing.
6. Apply the closed-manifest, normalized-path, containment, hash, and metadata
   checks already required by this design.

`build` must apply the same filesystem-entry, file-count, per-file, and
aggregate limits before writing or signing a manifest. A release ZIP extractor,
if provided, must independently enforce path safety, entry count, actual
decompressed bytes per entry, and actual aggregate decompressed bytes while
writing. The larger feed-download limits in `internal/iocupdate` protect
third-party update inputs and are not a substitute for release-pack limits.

Limit tests use injectable small budgets so the suite remains fast. Tests cover
every exact boundary, `max+1`, aggregate overflow, manifest read overflow,
declared ZIP size lies, actual decompression overflow, excessive entries, and
rejection of an invalid signature before a large or unreadable payload is
touched.

## Migration Plan

### Phase 1: Preserve Current Development

Create an inventory of modified, untracked, and ignored material before any
move or deletion. Record hashes for external archive inputs.

Capture the working source in the smallest set of logical, green commits. The
expected boundaries are core/CLI/report behavior, platform collectors, sigpack
trust tooling, and CI/build integration. Tightly coupled files stay together;
no artificial split may create a commit that fails its covering tests.

Only intended files are staged. Existing unrelated changes are never reverted.

The currently untracked source and configuration files have these explicit
outcomes before restructuring begins:

| Path | Classification | Outcome and commit group |
|---|---|---|
| `.github/workflows/ci.yml` | Real CI configuration | Keep; CI/build integration |
| `cmd/corvus/main_test.go` | Real CLI regression tests | Keep; core/CLI/report |
| `cmd/corvus/privilege_other.go` | Real portability code | Keep; core/CLI/report |
| `cmd/corvus/privilege_unix.go` | Real Unix code | Keep; core/CLI/report |
| `cmd/corvus/privilege_windows.go` | Real Windows code | Keep; core/CLI/report |
| `cmd/sigpack/main.go` | Real but transitional operator CLI | Keep; sigpack trust tooling, then refactor |
| `cmd/tmpgen/main.go` | Stale one-off report experiment | Delete; do not preserve as source |
| `internal/core/profile.go` | Real profile/platform policy | Keep; core/CLI/report |
| `internal/core/verdict.go` | Critical verdict/coverage logic | Keep; core/CLI/report |
| `internal/core/verdict_test.go` | Real security regression tests | Keep; core/CLI/report |
| `internal/sigpack/builder.go` | Real pack build/sign code | Keep and harden; sigpack trust tooling |
| `internal/sigpack/sigpack.go` | Critical pack trust boundary | Keep and harden; sigpack trust tooling |
| `internal/sigpack/sigpack_test.go` | Real security regression tests | Keep and expand; sigpack trust tooling |
| `sigpack/manifest.json` | Generated production metadata | Regenerate in artifact staging, then remove from source |

No secret was found in these files. The generated manifest contains hashes, not
private material. The key-generation path remains a secret-handling risk until
the repository-output guard is implemented.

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

Move durable build scripts under `scripts/`. Remove the stale one-off
`cmd/tmpgen` program. Update public documentation to describe the current Go
CLI and release process.

### Phase 4: Extract Sigpack Content

Add tested `cmd/sigpack` lifecycle commands and release automation. Produce and
verify a real artifact before removing tracked production content. Replace any
tests that depend on the repository's production pack with small fixtures.

Add resource-budget tests to `internal/sigpack` before implementing the pack
ceilings. Artifact extraction tests must distinguish the release-pack limits
from the existing, larger `internal/iocupdate` feed/archive limits.

Remove production `sigpack/`, duplicate `yara_rules/`, and stale generated
manifest files from the source tree. Verify that a downloaded release pack works
with the scanner using both explicit and executable-adjacent discovery.

### Phase 5: Verify the New Foundation

Run all acceptance checks in the working checkout and in a new clone. Inspect
the root layout and tracked file inventory. No cleanup phase advances while its
verification is failing.

CI adds a required Windows amd64 native-YARA job. It provisions the pinned
UCRT64/libyara toolchain with `scripts/setup-yara-toolchain.ps1`, caches it
using the Windows image, YARA version, and setup-script hash, and runs both
`CGO_ENABLED=1 go test -tags yara ./... -count=1` and the actual production
`scripts/build.bat package` entry point. The packaging test uses an ephemeral
signed fixture pack and no production private key.

The native job checks out or invokes the build from a path containing spaces,
proves batch error propagation and linker-argument quoting, inspects PE imports
for unexpected libyara/MinGW/protobuf runtime DLLs, and executes the packaged
scanner after removing MSYS2/UCRT64 directories from `PATH`. The YARA integration
test must compile a deterministic rule, scan a fixture, and assert the expected
match. A scheduled or release cache-miss run proves the toolchain bootstrap path
instead of relying permanently on cached native libraries.

### Phase 6: Rewrite History

Create local backup refs that preserve the pre-rewrite commits. Remove the
production sigpack and duplicate YARA paths from all rewritten refs. Perform the
rewrite in an isolated clone, expire unreachable objects only in the disposable
verification clone, and repeat the full acceptance matrix.

Remote history is changed only after reporting the rewritten commit map and
obtaining explicit human approval for the required force-push. Collaborators
must re-clone or reset to the rewritten history. If approval is withheld, the
source cleanup remains valid but old sigpack blobs remain in remote history.

Approval from an earlier phase, a general instruction to continue autonomously,
or wording such as "use your judgment" is not authorization for this operation.
Immediately before changing remote refs, present the exact old/new commit map,
all affected remote refs, the backup refs, and the collaborator re-clone/reset
requirement. Proceed only after receiving a new confirmation that explicitly
names both the history rewrite and force-push.

## Error Handling and Rollback

- No untracked or ignored source file is deleted based only on `.gitignore`.
- Archive verification precedes local deletion.
- Every migration phase ends in a green commit and can be reverted independently.
- Sigpack publication uses staging and never overwrites a known-good artifact.
- Pack build, extraction, and verification fail closed when any scanner-owned
  resource budget is exceeded.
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
- The Windows amd64 CGO/YARA job passes tagged tests and the actual release
  packaging entry point from a path containing spaces.
- The packaged Windows binary runs without the build toolchain on `PATH` and
  imports no unexpected YARA/MinGW/protobuf runtime DLL.
- A deterministic YARA rule matches its integration fixture through the real
  engine.
- Sigpack update/build/sign/verify integration tests pass without real network
  dependencies.
- Pack build and verify tests enforce manifest, file-count, filesystem-entry,
  per-file, aggregate-byte, signature-input, and overflow limits at and beyond
  their boundaries.
- Any release extractor rejects traversal, symlinks, excessive entries,
  declared-size lies, actual per-entry overflow, and actual aggregate overflow.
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
pack verification. Key generation refuses repository-local output, and neither
CI fixtures nor external archives may contain a production signing key.
