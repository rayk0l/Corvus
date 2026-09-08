# Clean-host baseline protocol for schema 3.1

Status: Phase 1 Batch 4 validation protocol

This protocol establishes the first measured identity-aware Corvus baseline.
It uses report schema `3.1` and scanner commit
`1a037e6fe19e60d81816bffafbbf788589b3d4eb`.

No real pre-identity V0 baseline exists. Do not describe the legacy projection
below as an historical measurement.

## Safety boundary

Raw JSON/HTML reports, the input manifest, host-selection notes, and copied
binaries are private engineering evidence. Keep them outside the repository or
under the ignored `.local/` directory. They contain or reference hostnames,
scan IDs, paths, command lines, network peers, and other endpoint evidence.

Only the sanitized aggregate produced by `cmd/baseline` may be considered for
Git. Before adding one, inspect it and confirm that it contains no hostname,
username, IP address, command line, sensitive path, scan ID, report path,
binary path, or stable host identity.

The aggregator requires at least three unique runs and rejects non-Windows
reports, schemas other than `3.1`, any commit/version other than the pinned
baseline build, non-standard profiles, mixed content states, inconsistent
collector/coverage models, reports produced with sensitive evidence enabled,
and unrecognized host-supplied architecture or process-metadata labels. It
never copies free-text finding evidence, collector errors/warnings, content
paths/warnings, report timestamps, report paths, hostnames, or scan IDs to the
aggregate.

## Cohort and controls

Use a small cohort of at least three distinct Windows endpoints that have no known active
compromise or intentionally deployed attack fixture. Record the clean-host
selection rationale privately. Routine software and normal enterprise controls
should remain enabled; do not add baseline-specific allowlists or tune the
endpoint to make Corvus quieter.

Every cohort run must use:

- the exact scanner commit above;
- one byte-identical `corvus.exe`;
- the same verified sigpack/content state;
- the `standard` profile with no module override;
- the same 30-minute timeout;
- `-include-sensitive-evidence` omitted;
- one scan per host, run elevated where policy permits.

Do not discard incomplete, partial, failed, timed-out, standard-privilege, or
content-unavailable runs. Their visibility state is part of the baseline.

Generate one random cohort salt on the private aggregation workstation and
transfer it securely to each participating host. Keep it outside Git:

```powershell
$SaltBytes = New-Object byte[] 32
$RNG = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$RNG.GetBytes($SaltBytes)
$RNG.Dispose()
$CohortSaltHex = -join ($SaltBytes | ForEach-Object { $_.ToString("x2") })
$CohortSaltHex
```

The host procedure derives a cohort-scoped HMAC of Windows `MachineGuid`.
`host_token` is used only to reject repeated hosts and is never emitted in the
aggregate. The salt, HMAC, and source identifier remain private host-identifying
records.

## Build provenance

Build in a clean checkout of the pinned commit. The following PowerShell
commands embed the commit in the report and calculate the binary SHA-256:

```powershell
$Commit = git rev-parse HEAD
if ($Commit -ne "1a037e6fe19e60d81816bffafbbf788589b3d4eb") {
    throw "Wrong baseline commit: $Commit"
}
$WorktreeState = git status --porcelain --untracked-files=all
if ($WorktreeState) {
    throw "Baseline scanner must be built from a clean checkout: $WorktreeState"
}
$Out = "C:\CorvusBaseline\build"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
go build -trimpath -ldflags "-X main.version=3.1-baseline.1 -X main.buildCommit=$Commit" -o "$Out\corvus.exe" ./cmd/corvus
$BinarySHA256 = (Get-FileHash -Algorithm SHA256 "$Out\corvus.exe").Hash.ToLowerInvariant()
$BinarySHA256
```

Preserve the printed hash in the private run record. Distribute that exact
binary to every host and verify it before each scan:

```powershell
$ExpectedBinarySHA256 = "<hash printed by the build step>"
$ActualBinarySHA256 = (Get-FileHash -Algorithm SHA256 ".\corvus.exe").Hash.ToLowerInvariant()
if ($ActualBinarySHA256 -ne $ExpectedBinarySHA256) {
    throw "Baseline binary hash mismatch"
}
```

## Run one clean Windows host

Open an elevated PowerShell session when permitted. Use a new private output
directory for each run. Do not place it inside the Git checkout.

```powershell
$Corvus = (Resolve-Path ".\corvus.exe").Path
$Sigpack = (Resolve-Path ".\sigpack").Path
$RunDir = Join-Path $env:ProgramData ("CorvusBaseline\raw\" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

& $Corvus -verify-sigpack -sigpack $Sigpack
$SigpackExitCode = $LASTEXITCODE

& $Corvus -profile standard -sigpack $Sigpack -timeout 30m -o $RunDir
$ScanExitCode = $LASTEXITCODE

$Report = Get-ChildItem -LiteralPath $RunDir -Filter "corvus_report_*.json" |
    Sort-Object LastWriteTimeUtc -Descending |
    Select-Object -First 1
if ($null -eq $Report) { throw "Corvus JSON report was not produced" }

$OS = Get-CimInstance Win32_OperatingSystem
$UBR = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
$OSVersion = $OS.Version
$OSBuild = if ($null -eq $UBR) { $OS.BuildNumber } else { "$($OS.BuildNumber).$UBR" }
$RawArchitecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$OSArchitecture = switch ($RawArchitecture.ToUpperInvariant()) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    "X86"   { "386" }
    default { throw "Unsupported Windows architecture: $RawArchitecture" }
}

$CohortSaltHex = "<private cohort salt from the aggregation workstation>"
$SaltBytes = New-Object byte[] ($CohortSaltHex.Length / 2)
for ($Index = 0; $Index -lt $SaltBytes.Length; $Index++) {
    $SaltBytes[$Index] = [Convert]::ToByte($CohortSaltHex.Substring($Index * 2, 2), 16)
}
$MachineGuid = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography").MachineGuid
$HMAC = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList @(,$SaltBytes)
$HostToken = -join ($HMAC.ComputeHash([Text.Encoding]::UTF8.GetBytes($MachineGuid)) |
    ForEach-Object { $_.ToString("x2") })
$HMAC.Dispose()

[ordered]@{
    report_path = $Report.FullName
    os_version = $OSVersion
    os_build = $OSBuild
    os_architecture = $OSArchitecture
    host_token = $HostToken
    scan_exit_code = $ScanExitCode
    sigpack_verification_exit_code = $SigpackExitCode
} | ConvertTo-Json
```

Keep the displayed per-host record private. The two exit codes are operational
notes only; report completeness and content state are read from the report.
Securely transfer each raw JSON report to the private aggregation workstation.

## Private aggregation manifest

Create a manifest outside Git. `binary_path` must identify the exact binary
used by every run. Do not add host labels or identifiers.

```json
{
  "format_version": "1",
  "baseline_commit": "1a037e6fe19e60d81816bffafbbf788589b3d4eb",
  "binary_path": "C:\\CorvusBaseline\\private\\corvus.exe",
  "runs": [
    {
      "report_path": "C:\\CorvusBaseline\\private\\run-01\\corvus_report.json",
      "os_version": "10.0.26100",
      "os_build": "26100.4946",
      "os_architecture": "amd64",
      "host_token": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
      "report_path": "C:\\CorvusBaseline\\private\\run-02\\corvus_report.json",
      "os_version": "10.0.26100",
      "os_build": "26100.4946",
      "os_architecture": "amd64",
      "host_token": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    },
    {
      "report_path": "C:\\CorvusBaseline\\private\\run-03\\corvus_report.json",
      "os_version": "10.0.19045",
      "os_build": "19045.4780",
      "os_architecture": "amd64",
      "host_token": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    }
  ]
}
```

Add one `runs` entry per report. Report paths, run numbers, and host tokens
remain local input and are not included in the aggregate.

From a checkout containing the Batch 4 tooling, run:

```powershell
go run ./cmd/baseline -manifest "C:\CorvusBaseline\private\manifest.json" -out "C:\CorvusBaseline\sanitized\schema-3.1-clean-host-aggregate.json"
```

The command exits nonzero rather than mixing incomparable or unsafe inputs.
Review the JSON manually before moving a sanitized copy into source control.

## Sanitized aggregate format

Aggregate format `1` contains only provenance values, controlled categorical
values, and counts:

- baseline/report format, scanner commit/version, and binary SHA-256;
- cohort size and grouped Windows version/build, OS architecture, and binary
  architecture;
- profile, privilege, hashed content version plus content verification state,
  and run verdict counts;
- complete/incomplete/cancelled/timed-out runs and coverage min/max/mean;
- per-collector required/status/error-presence/warning counts;
- finding counts by module, `Kind`, `EvidenceClass`, and assessment eligibility;
- process identity-field and unavailable-metadata counts;
- `observed_at` present/absent counts;
- Process finding multiplicity from scan-local raw-observation IDs and complete
  PID/start-time pairs;
- current post-dedup Process finding counts and the legacy/V0 projection;
- a fixed list of unavailable metrics.

`by_assessment_effect.eligible_to_affect` means the finding's existing
`EvidenceClass` is eligible to affect assessment. It does not claim that the
finding changed the run verdict. `supporting_only` means the class cannot affect
assessment independently. The aggregator calls the existing core eligibility
method and does not reimplement verdict thresholds.

Collector error and warning text is never emitted. The aggregate counts a
non-empty collector error and the number of warning entries. Process metadata
unavailability uses only the canonical schema 3.1 labels.

The content version is represented by its SHA-256 rather than copied as free
text. This permits exact same-version grouping without exposing an internal
content label. It is not the unavailable content-manifest SHA-256.

## Legacy/V0 projection

The projection is not a pre-identity observation and not historical V0 data.
It applies the removed Process scanner dedup key to the current schema 3.1
finding set, independently within each run:

```text
lowercase(trim(process basename), remove trailing .exe) + "|" + Details.pattern
```

The process basename comes from canonical `process_name`, with the legacy
`Details.process` value used only when the canonical value is absent. The
`Details.pattern` string is used byte-for-byte, matching the removed
implementation; only a missing or non-string value makes the key unavailable.
The projection retains one finding per key per run. It reports
projectable, unprojectable, projected, and removed counts. If any Process finding lacks a
basename or string `Details.pattern`, projection status is `partial`; the tool
reports only the safely projectable subset and does not estimate the missing
total.

## Unavailable measurements

Schema 3.1 reports cannot recover these values, so the aggregate labels them
unavailable instead of inventing them:

- an historical pre-identity V0 measurement;
- raw pre-dedup detector candidate counts;
- Process observations that emitted no finding;
- exact access-failure causes/counts without structured reason codes;
- realized per-finding contribution to the final verdict;
- the content manifest SHA-256.

Process multiplicity is therefore finding-level only. The legacy projection
cannot recover candidates removed before the schema 3.1 report was written.
