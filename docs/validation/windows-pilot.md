# Windows pilot validation gate

The Windows package is a **limited incident-responder pilot** only after this
gate passes. Code tests and an unsigned development build do not satisfy it.
Windows 10 22H2 is a compatibility target; Microsoft ended its regular support
in October 2025. Do not present it as a supported operating system.

## Inputs and custody

- Package one clean, named commit with `scripts/build.bat package`. Keep the
  Ed25519 private key, sidecar provenance, raw reports, and lab evidence
  outside Git. Record scanner, YARA, package, and manifest SHA-256 values.
- Extract the ZIP into an administrator-controlled folder. Confirm that Users,
  Authenticated Users, and Everyone cannot modify the scanner, `yara.exe`, or
  `sigpack/`. Run `corvus.exe -verify-sigpack` without network access.
- Use the same signed pack and scanner build for every clean-device run.
  Run elevated `corvus.exe` (the full scan) with sensitive evidence disabled. Save raw
  JSON and HTML reports in a private directory outside the repository.
- Verify that a non-elevated full scan and a pilot build with an invalid signed
  pack stop at preflight before collectors run. Diagnostic `-modules` selections
  remain explicitly limited assessments.

## Compatibility matrix

| Platform | Architecture | Required observation |
|---|---|---|
| Windows 10 22H2 | x64 | VM scan, collection and reporting |
| Windows 11 25H2 | x64 | VM scan, collection and reporting |
| Windows 11 26H2 | x64 | VM scan, collection and reporting |
| Server 2019 | x64 | VM scan, collection and reporting |
| Server 2022 | x64 | VM scan, collection and reporting |
| Server 2025 | x64 | VM scan, collection and reporting |

Record OS build, scanner/package hashes, privilege, scan duration, verdict,
collector statuses, `scan_scope`, YARA metrics, and failures for each cell.
Mark an unavailable OS release as *not tested*; do not infer compatibility.

## Clean hosts and controlled lab

1. Scan at least three distinct clean devices with the same signed package.
   Examine every elevated `full` finding by evidence family. A nonzero
   supporting finding count is acceptable; unverified clean-device evidence
   must not yield `SUSPICIOUS_ACTIVITY` or `LIKELY_COMPROMISED`.
2. In an isolated lab, use harmless file-hash and YARA fixtures plus controlled
   process command lines, service configurations, and event-log records. Record
   the expected observed fact, evidence class, confidence, and verdict before
   running each case. Include a benign counterpart for each case.
   For PowerShell, include multi-part 4104 records in Windows PowerShell and,
   where registered, PowerShell 7. Check source-channel identity, event time,
   fragment loss, query limits, and absence of raw script text in default reports.
   For Security 4688, test a benign `-File` launch, an encoded-command switch,
   missing command-line data, no audit records, access denial, and a full query
   limit. Confirm that these observations alone do not become a compromise
   verdict and that no raw command line enters default JSON or HTML.
   Include an authorized 4732 Administrators membership change with an empty
   `MemberName` and populated `MemberSid`, plus an authorized System 104 log
   clear. Neither may become a compromise verdict or claim unauthorized action.
3. Test inaccessible profiles and hives, a corrupt `NTUSER.DAT`, denied log
   access, file growth/size limits, and cancellation/timeout. Verify that
   failed or partial collectors and unavailable resource counts remain visible.
   For a task XML denied by the file ACL, check whether the local Task Scheduler
   XML query recovers the same definition; if both reads fail, the task collector
   must remain partial. Confirm a directory that vanishes during file discovery
   is counted separately from a permission-denied directory, and that the latter
   still limits coverage in JSON and HTML.
   Exercise transient CPU/RAM pressure and sustained pressure in a lab; confirm
   file workers reduce before a `resource_pressure` stop, the partial JSON/HTML
   reports are saved, and unrelated host CPU load alone does not stop Corvus.
4. Place a harmless marker that resembles a secret in a Startup command and
   PowerShell history. Verify the marker is absent from default JSON and HTML.
   Repeat with `-include-sensitive-evidence` only in the isolated lab.
5. Confirm the default scan finishes within the two-hour limit. Review false positives
   by evidence family and revise semantics or rules before extending the pilot.
   For this pilot, require `execution_status=finished` and `complete=true` on
   each elevated clean-host acceptance run. Any required collector in `partial`
   or `failed`, unavailable signed content, timeout, or resource-pressure stop
   blocks the release until its source gap is resolved and remeasured. Console
   progress reaching 100% does not satisfy this gate.
   Confirm `recommended_actions` stay proportional to evidence class and never
   prescribe destructive response for supporting observations.
   Check that `execution_status=finished` is distinct from `complete=false` and
   that the HTML percentage is labeled collector completion rather than progress.
   Terminate a lab scan during a collector and confirm the last atomic JSON/HTML
   checkpoint remains readable with `execution_status=unfinished`,
   `complete=false`, and the unfinished collector visible as pending.

Aggregate private reports with `go run ./cmd/pilotmetrics -reports <private-dir>
-cohort clean -out <sanitized-file>`. The output contains counts, build and pack
identities, and gate reasons only. It does not contain hostnames, paths, raw
commands, or finding text. A separate `-cohort lab` aggregate records controlled
lab counts; lab expectations still require a reviewed scenario matrix.
The lab aggregate remains non-passing until that review is recorded separately.
