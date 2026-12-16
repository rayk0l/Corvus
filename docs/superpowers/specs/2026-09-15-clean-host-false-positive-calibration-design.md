# Clean-Host False-Positive Calibration Design

Status: Approved design, implementation pending

Date: 2026-09-15

## Context

A completed Windows `standard`-profile engineering scan produced high coverage
but an unsupported `LIKELY_COMPROMISED` verdict on a host with no known active
compromise or intentionally deployed attack fixture. The raw report remains a
private local artifact and must not be committed. A prior cancelled,
low-coverage scan is supporting operational evidence only.

The completed report is the concrete regression corpus for this calibration.
It exposed detector semantics that promoted weak observations into malicious
behavior, including scanner binaries matching their own embedded detection
vocabulary, shared hosting infrastructure flattened into a domain IOC, RWX and
PE heuristics treated as malicious behavior, and ordinary administrative
artifacts treated as compromise-relevant traces.

This work fixes those root causes before Corvus is distributed to additional
test users. It must not tune the product to one host by adding broad filename,
process, publisher, or domain allowlists.

## Goals

- Classify every meaningful finding family in the completed clean-host report
  as a justified security finding, useful benign context/posture, false
  positive, or requiring more evidence.
- Prevent the clean-host regression corpus from producing a false
  `SUSPICIOUS_ACTIVITY` or `LIKELY_COMPROMISED` verdict.
- Prevent trusted Corvus scanner binaries from being classified as offensive
  tools because detector vocabulary is embedded in the binary.
- Ensure generic static strings, PE entropy, RWX PE sections, RWX process
  memory, dual-use tool references, and ordinary service installation do not
  become malicious behavior without materially stronger evidence.
- Preserve factually correct posture, exposure, context, coverage, failure,
  timeout, and partial-visibility information.
- Keep exact high-specificity evidence effective, including exact malicious
  hashes and exact known-malicious browser extension identifiers.
- Add positive and benign regression tests for every changed detector family.
- Produce a merge-ready, fully verified worktree without committing or making
  a friend-distribution build.
- Build a local test scanner after implementation and rerun the same host for
  a before/after comparison.

## Non-Goals

- Do not change the core evidence taxonomy or globally lower verdict
  thresholds.
- Do not add organization-specific allowlists.
- Do not suppress all observations present on the engineering host.
- Do not infer execution from file presence, static strings, MUICache, a DNS
  cache record, or a shortcut reference.
- Do not add a service-install correlation until normalized executable
  identity and reliable event time are both available.
- Do not sign content, enable the native YARA build, prepare a production
  release, distribute to friends, or commit changes in this task.
- Do not commit the raw report, host identifiers, paths, scan IDs, or copied
  binaries.

## Semantic Rules

All changed findings follow the existing contract:

```text
Observed Fact -> Interpretation -> Confidence -> Security Implication
```

The following rules apply throughout the change:

1. Static content association is not execution or malicious behavior.
2. A configuration or memory protection characteristic is not proof of abuse.
3. A cache, registry, event, or filesystem reference must be described as the
   source actually represents it.
4. Severity describes potential impact independently from evidence class and
   confidence.
5. Weak observations remain visible as `ANOMALY`, `EXPOSURE`, `POSTURE`, or
   `CONTEXT`, which do not affect the threat assessment.
6. `FORENSIC_TRACE` is reserved for a source that supports a historical event,
   not mere naming or presence.
7. Destructive remediation is forbidden for weak or supporting observations.
8. Exact malicious hashes remain `CONFIRMED_INDICATOR`; no benign policy may
   downgrade them.

## Regression-Corpus Classification

| Finding family | Classification | Intended result |
| --- | --- | --- |
| Exact malicious file hash | Justified security finding | Preserve `CONFIRMED_INDICATOR` behavior. |
| Corvus binaries matching BloodHound, CrackMapExec, or Potato strings | False positive | Suppress only endogenous string-rule collisions after validating Corvus Go build identity. Continue hash, YARA, and PE analysis. |
| PingCastle matching `getTGT` and `getST` | False positive | Generic short tokens cannot create a high-confidence family identification. Remaining static association is supporting `ANOMALY`. |
| Generic static file-signature match | Requires more evidence | Report a file-content string association with verification-oriented remediation; do not claim malware or execution. |
| High-entropy or RWX PE section | Requires more evidence | Use `ANOMALY`; use `CONTEXT` for signed/installer cases. Remove malicious-behavior and execution claims. |
| `raw.githubusercontent.com` as a malicious/C2 domain | False positive | Stop reducing URL-level feed entries to unsupported host-level IOCs and remove the contaminated entry from current content. |
| Dedicated domain IOC found in resolver cache | Requires more evidence | Report an exact local threat-intelligence set match as `FORENSIC_TRACE`; do not claim outbound traffic, C2, or malicious use. |
| FortiClient telemetry hostname called possible tunneling | False positive | A positively recognized benign telemetry naming scheme produces no security finding. |
| RWX process memory without content or injection evidence | Requires more evidence | Use `ANOMALY`, or `CONTEXT` for expected/trusted cases. Remove the standalone T1055 implication. |
| Nmap installer named by MUICache | False positive as execution evidence | MUICache is `CONTEXT`; stronger BAM/UserAssist dual-use references are `ANOMALY`, not threat-assessment evidence. |
| Ordinary Event 7045 service installation | Useful benign context | Protected-path installs are `CONTEXT`; user-writable or otherwise suspicious paths are `ANOMALY`, not malicious behavior. |
| Shortcut containing `cmd.exe` for a local tool | False positive | Require a LOLBin reference plus behavior-specific suspicious syntax; never call a shortcut weaponized from a single token. |
| ISO, IMG, VHD, or bundled CHM presence | Useful benign context | Aggregate routine disk-image presence as context. Staging location may raise it to anomaly but not threat evidence. Bundled documentation remains context. |
| Store-installed extension with broad permissions | Useful context/anomaly | Preserve permissions as observed. Store-installed items are context; sideloaded broad-permission items are anomaly. Exact known-bad IDs remain confirmed indicators. |
| `.env`, PuTTY sessions, and saved Wi-Fi profiles | Justified exposure | Preserve existence-only `EXPOSURE`; state that values and contents were not read and do not imply disclosure. |
| Wide-bound SMB listener | Justified exposure | Preserve `EXPOSURE`; say wide-bound, not externally reachable, unless reachability is observed. |
| Firewall, BitLocker, VSS, and AutoRun findings | Justified posture | Preserve `POSTURE`; keep them non-assessment-bearing and remove absolute impact wording where necessary. |
| Expired or legacy Windows roots | Useful context | Preserve aggregated `CONTEXT`. |

## Architecture

### File Scanner Evidence Layers

The file scanner keeps four distinct layers:

1. Exact SHA-256 IOC match remains `CONFIRMED_INDICATOR`, confidence 98, and is
   evaluated before all downgrade or suppression policy.
2. Generic string signatures become `ANOMALY`. Titles and descriptions state
   exactly which strings were observed. Confidence represents the strength of
   the family association, not certainty of maliciousness. MITRE execution
   mappings and destructive remediation are removed. The initial bounded
   policy uses confidence 55 while retaining the signature's severity-derived
   risk as potential impact, not proof.
3. YARA matches are classified by explicit rule strength and provenance as
   described below.
4. PE packer names, entropy, and RWX sections become `ANOMALY`, or `CONTEXT`
   when trusted signature or installer evidence supports a routine benign
   interpretation.

`debug/buildinfo.ReadFile` is used to identify a candidate whose main package
is exactly `github.com/rayk0l/corvus/cmd/corvus`. For such candidates, only the
known signature IDs whose vocabulary is compiled into Corvus are omitted from
the generic string layer. This is not a trust grant: exact hash matching,
YARA, PE parsing, signer inspection, and all unrelated signature IDs continue.
Basenames, paths, or wildcard names are never sufficient for this decision.

The signed-security-tool policy rewrites evidence class, title, description,
confidence, and remediation together. A recognized trusted signer may provide
benign context, but an unsigned same-name file, unknown signer, revoked signer,
or exact malicious hash receives no signer-based downgrade.

### YARA Strength And Provenance

YARA is not inherently assessment-bearing. Classification uses both namespace
provenance and the reserved `corvus_high_specificity` tag:

- community namespaces are always supporting `ANOMALY`, even if a third-party
  rule uses the reserved tag;
- curated non-community rules without the tag are `ANOMALY`;
- only a curated non-community rule with the reserved tag, representative
  positive evidence, a benign regression fixture, and reviewed wording may be
  assessment-eligible; that path is `CONFIRMED_INDICATOR`, `HIGH`, confidence
  90 because it represents a validated deterministic content indicator rather
  than observed execution;
- no existing rule is bulk-tagged during this calibration.

Untagged and community matches use `ANOMALY`, `HIGH`, confidence 60. Risk
continues to describe the potential implication if the association is real;
the evidence class prevents the static heuristic from affecting assessment.

The YARA classifier is a pure Go function tested without libyara. Native YARA
loading remains behind the current build tag. If libyara is unavailable in the
local environment, the unverified native build is reported as a validation
gap rather than treated as passing.

### Domain IOC Ingestion And DNS Interpretation

URL-level feeds such as URLhaus and OpenPhish must not automatically populate a
host-only domain set by discarding path and query evidence. Dedicated domain
feeds and API indicators explicitly typed as domains remain eligible inputs.
The exact shared content host observed in the regression corpus is rejected at
domain-ingestion boundaries and removed from the current pack so historical
merge preservation cannot reintroduce it. No wildcard shared-domain allowlist
is added.

The DNS collector reports the directly observed fact: a resolver cache name
exactly matched the local domain threat-intelligence set. The finding becomes
`FORENSIC_TRACE`, `HIGH`, confidence 75. It does not claim the endpoint made an
outbound connection, contacted C2, downloaded content, or used the domain
maliciously. Remediation requests cache preservation and process/source
investigation rather than immediate blocking.

Known FortiClient telemetry patterns are recognized before tunneling finding
creation and produce no security finding.

### RWX Memory Interpretation

RWX enumeration remains unchanged and visible. A pure classifier consumes only
observed attributes: region count, aggregate size, large-region presence,
process path class, and available signer result.

- known expected services and trusted installed software produce `CONTEXT`;
- other RWX-only observations produce `ANOMALY`, with higher risk allowed for
  unusually large or numerous regions;
- no RWX-only result receives `MALICIOUS_BEHAVIOR` or claims injection;
- promotion requires a separate high-specificity content or injection
  observation, which this scanner does not currently collect.

No new process-name allowlist is added for applications observed on the
engineering host.

### Historical Tool Artifacts

Artifact provenance controls interpretation:

- MUICache indicates shell metadata association and is `CONTEXT`;
- BAM/DAM and UserAssist can support execution-like history but a dual-use tool
  remains `ANOMALY` without suspicious context;
- exact malicious file identity, command behavior, or an independent linked
  observation remains separate and may carry stronger semantics.

Titles name the source and observed tool-name reference. They do not say that
an attack tool executed maliciously.

### Service Installation Events

Event 7045 is preserved as a direct service-installation observation. A pure
classifier normalizes the image path and applies these interpretations:

- protected system or installed-application path: `CONTEXT`;
- user-writable, temporary, relative, or malformed path: `ANOMALY`;
- no service event alone is `MALICIOUS_BEHAVIOR`.

Repeated ordinary events for the same normalized service identity may be
grouped while retaining count and a bounded sample of image paths. Missing
event time remains explicit. No causal or temporal correlation is created when
time or stable executable identity is unavailable.

### Shortcut And Artifact Presentation

Shortcut bytes are evaluated for behavior combinations, not isolated LOLBin
names. Examples include PowerShell plus encoded-command or network retrieval
syntax, `certutil` plus `urlcache`, or `bitsadmin` plus `transfer`. A local
`cmd.exe /k local-tool.cmd` reference is a required benign regression.

Disk images are aggregated into one supporting context finding with a count
and bounded extension summary. Presence is not described as mounting or
execution. A temporary staging path may produce an anomaly but remains
non-assessment-bearing. Bundled CHM documentation remains context.

### Browser, Credential, Port, Posture, And Certificate Findings

- Browser permissions remain visible. Store provenance supports `CONTEXT`;
  sideloading plus broad permissions supports `ANOMALY`; exact known-bad IDs
  remain `CONFIRMED_INDICATOR`.
- Existence-only credential or security material remains `EXPOSURE`. Details
  state that contents or secret values were not read. No disclosure is claimed.
- SMB bound to all interfaces remains `EXPOSURE`, but the title does not claim
  external reachability without firewall and network-path evidence.
- Firewall, disk encryption, shadow-copy, and AutoRun observations remain
  `POSTURE` and cannot alter the compromise verdict.
- Expired and legacy trusted roots remain aggregated `CONTEXT`.

## Assessment Coverage Sufficiency

Visibility completeness and assessment sufficiency are separate properties.
`complete` remains false whenever a required collector is partial, failed, or
skipped, content is unavailable, or the scan times out. Partial limitations and
errors remain visible in collector results.

An additive `assessment_coverage_sufficient` field is serialized on partial
collector results so reloaded reports produce the same deterministic
assessment. The field is omitted for success and unsupported results, where it
has no meaning. An absent field on a partial result means false and therefore
assessment-limiting. The rules fail safe:

- success is sufficient;
- unsupported collectors are excluded under the existing platform contract;
- required failed or skipped collectors are limiting;
- timeout or unavailable required content is limiting;
- a partial result is limiting unless the collector explicitly marks its
  measured limitation sufficient;
- strong qualifying evidence still wins over incomplete coverage.

For the process collector, a partial metadata result is non-limiting only when
all of these conditions hold:

1. process enumeration completed without cancellation or source failure;
2. every enumerated observation was passed through analysis;
3. each observation retained the minimum PID and process-name identity;
4. missing optional metadata affects no more than 5 percent of observations;
5. the exact missing and total counts remain in the partial error.

All other process partials remain limiting. The current fixed coverage score
calculation is preserved in this calibration, so a partial collector remains
visible in the percentage even when the bounded gap is assessment-sufficient.

Because assessment sufficiency is a new serialized semantic and verdicts can
now distinguish non-limiting partial coverage from limiting partial coverage,
new reports use schema `3.2`. Existing schema `3.1` reports remain readable and
fail safe because their partial results do not contain the new field. The
schema `3.1` baseline protocol and pinned baseline commit are not repinned in
this task; that requires a separate decision after same-host validation.

When no finding crosses a threat threshold:

- sufficient assessment coverage yields `NO_INDICATORS_DETECTED`, even if
  `complete` is false;
- materially limiting coverage yields `INCONCLUSIVE`.

## Error And Failure Behavior

- Cancellation and timeout remain distinct and always produce reports when
  possible.
- A cancelled or timed-out collector cannot mark its coverage sufficient.
- Malformed or unavailable identity, signer, build info, YARA provenance, or
  event time fails closed: the weak observation remains supporting evidence
  and receives no stronger interpretation.
- Feed parsing failure remains visible and cannot silently erase the last
  known content. Unsupported URL-to-domain conversion is rejected by design,
  not treated as a fetch failure.
- Removing the contaminated domain must not remove manual comments or
  unrelated domain indicators.
- Weak findings never recommend delete, quarantine, termination, blocking, or
  configuration mutation.

## Test Design

Implementation follows TDD. Each changed family receives a benign/negative
test and a positive-preservation test.

### File Scanner

- Corvus build identity with each endogenous signature ID produces no
  offensive-tool string finding.
- Renaming the Corvus candidate does not change the result.
- A non-Corvus file named `corvus.exe` receives no identity exemption.
- Unreadable or malformed build info fails closed.
- Exact bad-hash matching remains `CONFIRMED_INDICATOR` and cannot be
  downgraded.
- `getTGT` or `getST` alone does not identify Impacket.
- A controlled generic string match remains visible as `ANOMALY` with
  non-destructive wording.
- High entropy and RWX section observations remain `ANOMALY`; signed installer
  cases remain `CONTEXT`.
- Trusted known security-tool signer, unknown signer, unsigned same-name file,
  and revoked signer cases are covered.

### YARA

- Curated explicitly tagged high-specificity rule follows the approved
  assessment-eligible path.
- Curated untagged rule remains `ANOMALY`.
- Community rule remains `ANOMALY` even if it uses the reserved tag.
- Generic YARA wording and remediation remain supporting and non-destructive.

### IOC Update And DNS

- A malicious URL hosted under the shared content host does not populate the
  host-only domain set.
- Historical merge input containing the contaminated host is sanitized without
  deleting unrelated or manual content.
- A dedicated domain feed indicator remains in the set.
- A resolver cache exact match reports local-set membership as
  `FORENSIC_TRACE` without C2, outbound, download, or block claims.
- Recognized FortiClient telemetry emits no tunneling finding.

### Memory, Historical Artifacts, Events, And Shortcuts

- RWX-only fixtures modeled after trusted installed software, shell, graphics,
  and developer-tool processes remain `CONTEXT` or `ANOMALY` and do not affect
  assessment.
- A large RWX-only region may raise risk but not evidence class.
- MUICache Nmap installer reference is `CONTEXT`; BAM/UserAssist dual-use trace
  is `ANOMALY`.
- Protected-path Event 7045 is `CONTEXT`; user-writable Event 7045 is
  `ANOMALY`; neither alone changes verdict.
- Local `cmd.exe /k local-tool.cmd` shortcut is benign.
- PowerShell encoded-command and network-retrieval shortcut combinations remain
  positive anomalies.

### Supporting Findings

- Store-installed and sideloaded browser permission cases retain their
  distinct context/anomaly semantics; exact known-bad ID remains confirmed.
- `.env`, PuTTY session, and Wi-Fi-profile existence remain `EXPOSURE` and
  non-assessment-bearing.
- Wide-bound SMB wording does not assert reachability.
- Posture and certificate context remain visible and cannot alter assessment.

### Assessment And Report Regression

- Minor explicit process partial plus no threat evidence yields
  `NO_INDICATORS_DETECTED`, `complete=false`, and visible partial details.
- Unknown or substantial partial, required failure, timeout, or unavailable
  content plus no threat evidence yields `INCONCLUSIVE`.
- Exact high-specificity evidence wins over limiting coverage.
- The privacy-safe synthetic clean-host corpus cannot produce
  `SUSPICIOUS_ACTIVITY` or `LIKELY_COMPROMISED`.
- Serialization and reload preserve assessment sufficiency and verdict.
- New reports declare schema `3.2`; legacy schema `3.1` partial results remain
  assessment-limiting when re-evaluated.
- JSON and HTML do not contain unsupported malicious, execution, C2, outbound,
  or destructive-remediation wording for changed weak-signal families.

## Expected Before And After

Before calibration, the completed report contains 75 findings and reaches
`LIKELY_COMPROMISED`, driven by generic string self-detections, a shared-host
domain IOC, and other weak observations carrying malicious-behavior semantics.

After calibration on the same host:

- exact known-malicious evidence remains capable of strong verdicts;
- Corvus endogenous string collisions disappear;
- the shared content host no longer appears as a domain IOC;
- weak static, memory, registry, event, and shortcut observations remain
  supporting only;
- valid exposure, posture, and context remain visible, with repetitive benign
  artifacts grouped where specified;
- a bounded process metadata gap may leave `complete=false` while allowing
  `NO_INDICATORS_DETECTED` when assessment coverage is sufficient;
- no clean-host weak-signal family yields `SUSPICIOUS_ACTIVITY` or
  `LIKELY_COMPROMISED`.

Exact finding counts are not a success criterion because endpoint state can
change between scans. The comparison is based on finding families, semantics,
coverage, and verdict.

## Verification

Run focused tests for every changed package before broader checks, then run:

```powershell
go test ./... -count=1
go test -race ./... -count=1
go vet ./...
git diff --check
```

Build a Windows AMD64 calibration-test scanner from the merge-ready worktree,
embed a truthful test version and commit provenance without claiming a clean
release, verify the binary hash, verify the same local content pack, and run the
same elevated `standard` profile with the same 30-minute timeout on the same
host. Preserve both reports privately and compare:

- verdict;
- complete, coverage, and assessment-sufficiency state;
- collector statuses and limitations;
- finding families and evidence classes;
- retained posture/exposure/context;
- removed false-positive families;
- any new or unexpected findings.

If native libyara is unavailable, report the `-tags yara` build as unverified;
the pure YARA policy tests are still mandatory. Do not prepare the
friend-distribution build and do not commit until the user reviews the final
implementation and verification report.

## Likely Implementation Surface

- `internal/core/registry.go`
- `internal/core/verdict.go`
- `internal/core/verdict_test.go`
- `internal/report/report.go`
- `internal/report/report_test.go`
- `internal/collectors/process/scanner.go`
- `internal/collectors/process/scanner_test.go`
- `internal/collectors/filescan/scanner.go`
- `internal/collectors/filescan/policy.go`
- `internal/collectors/filescan/signatures.go`
- `internal/collectors/filescan/*_test.go`
- `internal/collectors/filescan/yara_cgo.go`
- `internal/collectors/filescan/yara_nocgo.go`
- `internal/iocupdate/feeds.go`
- `internal/iocupdate/parsers.go`
- `internal/iocupdate/updater.go`
- `internal/iocupdate/*_test.go`
- `sigpack/tp/bad_domains.txt`
- `sigpack/tp/malware_signatures.json`
- `internal/collectors/dns/*`
- `internal/collectors/memscan/*`
- `internal/collectors/amcache/*`
- `internal/collectors/eventlog/*`
- `internal/collectors/attackvec/*`
- `internal/collectors/browser/*`
- `internal/collectors/cred/*`
- `internal/collectors/ports/*`
- relevant report and baseline serialization/regression tests

The final implementation should remain smaller than this conservative surface
where existing helpers already provide the required behavior. No unrelated
refactoring is included.
