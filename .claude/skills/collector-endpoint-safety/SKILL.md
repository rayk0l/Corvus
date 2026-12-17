---
name: collector-endpoint-safety
description: Use when adding a Corvus collector or changing how one runs commands, opens files, registry keys or event logs, handles errors, timeouts, locale or sensitive evidence. Checklist that keeps collection read-only, local-only and honest about coverage.
---

# Collector Endpoint Safety

A collector runs elevated on a possibly compromised endpoint. Treat every path,
name, registry value and command output it reads as attacker-controlled.

## Execution

- Start child processes only through `collectorutil.SystemCommand` /
  `SystemBinary` on Windows: the System32 root comes from
  `GetSystemWindowsDirectory`, never from `PATH` or `%SystemRoot%`.
  On Unix, use absolute paths to system tools.
- Child processes must be read-only queries (for example `wevtutil qe`,
  `schtasks /query`). No `/set`, `/delete`, `/create`, service start/stop,
  firewall or policy change, ever.
- Every child process and long walk takes the collector `ctx` and stops on
  cancellation; a timeout is a failure, not an empty result.
- Do not parse localized display text when a locale-independent field exists
  (event IDs, XML fields, numeric codes). See
  `docs/validation/locale-validation.md`.

## Opening endpoint-derived paths

- Pass every path that came from endpoint data (registry, task XML, service
  ImagePath, LNK target, history) through `pathguard.Check` before opening it.
  It rejects UNC/remote drives and reparse points whose target leaves the
  machine or cannot be read (cloud placeholders), which could otherwise start
  a network fetch or authenticate to an attacker share.
- Record a rejected path with `pathguard.Reason`; do not silently skip it.
- No network calls from collectors. `internal/iocupdate` must never be
  imported from scan code.

## Coverage honesty

- Return `Partial` with `core.NewPartialCoverageError(material, ...)` when part
  of the source could not be read; `material=true` (the fail-safe default)
  when the gap limits assessment.
- Access denied, missing tool, unsupported OS and empty source are distinct
  outcomes. Only a successfully read empty source is "no findings".
- Assessment-class findings need a source locator (`path`, `registry_key`,
  `source_log` + record ID, `sha256`, PID+start time); see `internal/core/locator.go`.
- Bind process identity with `collectorutil.StampProcessIdentity` (PID plus a
  start time not after the observation); never guess a PID's identity.

## Privacy

- Default reports omit raw command lines and secret-bearing values; full text
  only behind `Config.IncludeSensitive` (`-include-sensitive-evidence`).
- Prefer existence/metadata checks over reading secrets (credential files:
  presence, size, mtime; never contents).

## Self-footprint

Corvus's own activity creates artifacts on the endpoint: 4688 events and
Prefetch entries for `corvus.exe`, `yara.exe`, `wevtutil.exe`,
`powershell.exe`; file access times; elevated token use. When a collector adds
a child process, note it so responders can separate scanner noise from
attacker activity. Whether Corvus reports its own earlier runs as findings
is not yet verified (review item O6); check it when a collector reads 4688,
Prefetch, BAM/UserAssist or process command lines.

## Tests

Add a test for the failure path (access denied / tool missing / cancelled) and
assert status and coverage, not just "no findings".
