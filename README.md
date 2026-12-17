# Corvus — Offline Endpoint Assessment

**Windows-first, offline, read-only endpoint assessment for incident responders.**
The limited Windows pilot requires an administrator-run scanner, a verified
YARA sidecar, and a signed local content pack. Linux and macOS collectors are
strategic work in progress; their coverage claims depend on validation.
The scanner makes no network calls during endpoint assessment.
The pilot compatibility matrix includes Windows 10 22H2 for testing, but
Microsoft's support for that release ended in 2025; see the
[Windows pilot validation gate](docs/validation/windows-pilot.md).

## Quick Start

```
corvus.exe                              # full scan → HTML + JSON report
corvus.exe -sigpack ./sigpack           # load local IOC/signature/YARA content
corvus.exe -modules file_scanner,network_scanner  # diagnostic subset; incomplete assessment
corvus.exe -verify-sigpack              # verify the signed local pack offline
corvus.exe -list-modules
```

On Windows, run `corvus.exe` from an elevated terminal after extracting the
pilot ZIP to an administrator-controlled directory. The default `full`
scan verifies the adjacent signed `sigpack/` automatically and saves reports
to `%LOCALAPPDATA%\Corvus\reports`. Use `-o <private-directory>` to choose
another location. `corvus` is not added to `PATH` by the portable ZIP.
The full Windows scan stops at preflight if it is not elevated; a signed pilot
build also stops before collection when its content pack fails verification.
Explicit `-modules` selections remain diagnostic runs with incomplete assessment.

Outputs: `corvus_report_<ts>.html` (dark dashboard, self-contained) and
`.json` (machine-readable, diff-friendly). Report schema 3.4 separates
assessment evidence from measured scope and supporting context. The
`coverage_percent` value measures collector completion, not the share of
users or files examined; see `scan_scope` and collector metrics for limits.
`execution_status` separately records whether the scan run finished, stopped
early, or left an `unfinished` checkpoint after an unexpected termination.
Corvus atomically updates JSON and HTML after each completed collector; an
`unfinished` report is never a completed negative assessment. A finished run
may still have incomplete visibility. ProfileList entries
whose local directory and loaded hive are both absent are counted as
`scan_scope.profiles.not_present`, separately from inaccessible profiles.

PowerShell review uses available 4104 script-block records from registered
Windows PowerShell and PowerShell 7 event channels, plus PSReadLine
history. It reconstructs multi-part 4104 records before inspecting syntax;
missing fragments or a full event-query limit appear as partial coverage.
Script-block text and encoded data stay out of the default report. A 4104
record of suspicious syntax does not prove the command succeeded; PSReadLine
history need not contain noninteractive `-File` runs. When present, Security
4688 process-creation records add historical PowerShell launch context and
encoded-command syntax observations. Command-line fields can be absent unless
the relevant Windows audit policy is enabled; that gap remains visible. Raw
4688 command lines are not written to the report. A 4688 process creation does
not establish that a script succeeded, and neither 4688 nor a live process
snapshot reconstructs commands typed inside an interactive shell.
The full Windows scan includes supported collectors and fixed local drive-letter
roots, with a two-hour default timeout. Network and removable drives are excluded
and counted in `scan_scope.file_root_exclusions`. Volumes without a drive letter
are not yet enumerated; `scan_scope.file_root_policy` records this boundary.
`-profile standard` and `-profile deep` are compatibility aliases for `full`;
`quick` is retired. Sustained endpoint resource pressure first reduces file
workers, then ends the scan with a partial report if pressure persists. The
console reports collector and file-analysis phase progress; percentages do not
represent overall endpoint coverage.
The guard samples local CPU and RAM every five seconds. After 30 seconds of
Corvus-contributing pressure it reduces file workers from four to two, then
one; two more minutes at minimum load ends the scan and records `stop_reason`.
Set `NO_COLOR=1` to suppress terminal colors. Redirected output contains no
ANSI color codes.

## Deployment layout

```
corvus-folder/
├── corvus(.exe)          # scanner binary
├── yara.exe              # hash-pinned Windows pilot sidecar
└── sigpack/
    └── tp/               # intel: bad_ips/hashes/domains/tor_exits.txt,
                          # malware_signatures.json and curated YARA rules
```

Without the signed pack, the pilot assessment is incomplete. See
[Building Corvus](docs/operations/build.md)
for Go 1.25 build and release entry points. Keep reports, keys, caches, and
engineering evidence out of Git as described in
[Local and Private Data](docs/operations/local-data.md).

The reproducible clean-host measurement workflow is documented in
[Clean-host baseline protocol](docs/validation/clean-host-baseline.md).
`cmd/baseline` is pinned to that protocol (schema 3.1, commit `1a037e6`) and
deliberately rejects current schema 3.4 reports; measuring the current build
needs a new protocol version, not a relaxed check.

## Content packs

Corvus only consumes content from the local `sigpack/` directory. The scanner
does not download or refresh IOC and YARA data. Production packaging requires
a separately supplied, signed pack; the release artifact is not a source input.

Signature revocation is offline-first and manual: optionally curate
`sigpack/tp/revoked_certs.txt` (one SHA-1 signer thumbprint per line) —
listed certificates lose their trusted-signature benefits during scans.

## Collector matrix

The marks below describe implemented collector paths, not validated platform
support. The pilot validation gate currently applies only to Windows x64.

| Collector | Win | Linux | macOS | Finds |
|---|---|---|---|---|
| file_scanner | ✓ | ✓ | ✓ | hash IOCs, string sigs, PE entropy/packer/RWX, installer awareness; YARA on Windows only |
| network | ✓ | ✓ | ✓ | threat-intelligence/Tor peer matches, dual-use process peers, user-location process peers |
| ports | ✓ | ✓ | ✓ | TCP listeners, bind scope, owning process |
| process | ✓ | ✓ | ✓ | observed LOLBin command-line patterns |
| persistence | ✓ | ✓ | ✓ | Run keys / cron+systemd / LaunchAgents |
| schedtask | ✓ | – | – | hidden/elevated LOLBin tasks (XML) |
| hosts | ✓ | ✓ | ✓ | DNS hijack entries |
| dns | ✓ | – | – | cache IOCs, DGA/tunneling heuristics |
| eventlog | ✓ | ✓ | ✓ | Win: failed logons, account/group changes, log clearing, service installs, 4688/4104 syntax; Linux: auth.log/secure or journal; macOS: sshd unified log (best-effort, 3 days) |
| pshistory | ✓ | ✓ | ✓ | PSReadLine history text patterns (Linux/macOS: PowerShell 7 history) |
| usb | ✓ | ✓ | ✓ | BadUSB hardware table; storage history (Win), live devices via sysfs/ioreg (Linux/macOS) |
| attack_vector | ✓ | ✓ | ✓ | weaponised .lnk, ISO/VHD, CHM context, XLL |
| browser | ✓ | ✓ | ✓ | risky-permission / sideloaded extensions |
| credential | ✓ | ✓ | ✓ | key/cloud files, Wi-Fi+VNC+PuTTY presence-only (Win); key/cloud file presence (Linux/macOS) |
| service | ✓ | ✓ | ✓ | suspicious ImagePath, user-writable services (Win); systemd units (Linux); launchd jobs (macOS) |
| secconfig | ✓ | ✓ | ✓ | firewall/UAC/RDP/SMBv1/BitLocker/LSASS/VSS… (Win); OpenSSH config + SELinux/AppArmor (Linux); SIP/FileVault/Gatekeeper (macOS) |
| certstore | ✓ | ✓ | ✓ | rogue/self-signed CAs (Win); expired + weak-algorithm PEM bundle audit (Linux/macOS) |
| vuln | deferred | deferred | – | version-aware matching is outside the pilot |
| prefetch | ✓ | – | – | Prefetch filename references; file time is not verified execution time |
| amcache | ✓ | – | – | UserAssist ROT13, BAM/DAM, MUICache |
| memscan | ✓ | ✓ | – | RWX regions, JIT allowlist, trusted downgrade (Win); anonymous RWX in /proc maps (Linux) |

Platform marks follow `core.ModuleSupported`; a collector marked `–` reports
`unsupported` on that platform rather than a clean result.

The **correlation engine** currently has no active rules. Process-instance
linkage and evidence-dependence primitives are available, but entity-linked
attack stories remain suspended until individual rules satisfy their evidence
and relationship gates.

## False-positive philosophy

- Signature-aware everywhere: trusted-signed installers/heuristics are
  suppressed or downgraded to INFO with an explicit reason.
- Installer-framework awareness (NSIS/Inno/InstallShield/…) — compressed
  payloads are by design.
- Collector-specific deduplication preserves distinct process instances and raw
  observations; confidence 0-100 per finding.
- Existence-only credential checks — secret values are NEVER read.
- Read-only scan: collectors never change configuration or delete data. The scan itself still leaves normal OS traces (process-creation events, Prefetch, file access times, the report file).
- Local-only file access on Windows: paths read from the endpoint (task
  commands, service binaries, ProfileImagePath, NTUSER.DAT, startup entries,
  signature targets) pass a path guard before any filesystem call. UNC and
  WebDAV paths (`\\host\share`, `\\?\UNC\...`, `\\host@SSL\...`), device
  paths, mapped network drives and reparse points whose target is remote or
  unreadable are not opened; findings record `network path, not accessed`
  (or the matching reason) and leave the signature unverified. The check runs
  immediately before the open but cannot make it atomic, so an attacker able
  to swap a local path for a remote reparse point in that window is a
  residual risk; isolate the endpoint from untrusted networks where possible.

## Intel sources & roadmap

- YARA integration (verified native sidecar, process-isolated on Windows)
- Linux/macOS collectors for eventlog/persistence parity
- corvus-intel community feed repo (minisign-signed packs)
- Per-org allowlists (`sigpack/fp/`)

## Distribution Packages

| Package | YARA engine | Notes |
|---|---|---|
| corvus_windows_amd64 | required | gated pilot packaging from a clean commit |
| corvus_linux_amd64 | no | hash IOC + string sigs; all other collectors active |
| corvus_darwin_arm64 / amd64 | no | hash IOC + string sigs |

Unix binaries: `chmod +x corvus` after extracting (zip does not preserve
the exec bit), run from the folder containing sigpack/.

## License

The repository currently carries an MIT `LICENSE`. The licensing direction is
under review, and third-party detection content under
`sigpack/tp/yara/community/` keeps its own licences (Elastic License v2,
DRL 1.1, CC BY-NC 4.0 and others) and is excluded from releases. See the
[licensing decision record](docs/product/licensing-decision.md).
