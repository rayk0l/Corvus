# Corvus — Cross-Platform Endpoint Threat Scanner

**Portable endpoint threat detection for Windows, Linux and macOS.**
Drop the folder on any machine, run as Administrator/root, get an HTML
report with risk scoring and MITRE ATT&CK mapping. No installation, no
agent, no internet required.

> Go implementation of the original Python scanner
> (preserved under `legacy-python/`). Same detection philosophy,
> ~30× smaller binary, true cross-platform.

## Quick Start

```
corvus(.exe)                            # full scan → HTML + JSON report
corvus.exe -quick                       # triage (skips heavy collectors)
corvus.exe -low                         # idle priority for weak PCs
corvus.exe -sigpack ./sigpack           # load IOC/signature/CVE intel
corvus.exe -modules file_scanner,network_scanner
corvus.exe -list-modules
```

Outputs: `corvus_report_<ts>.html` (dark dashboard, self-contained) and
`.json` (machine-readable, diff-friendly).

## Deployment layout

```
corvus-folder/
├── corvus(.exe)          # static binary
└── sigpack/
    └── tp/               # intel: bad_ips/hashes/domains/tor_exits.txt,
                          # malware_signatures.json, cve_database.json
```

Without sigpack all behavioural checks still run; IOC layers just have
no data (a loud warning prints). Build: `go build -o corvus.exe ./cmd/corvus`
(Go 1.24+, no cgo required).

## Updating intel

`corvus.exe -update-iocs` refreshes sigpack/tp from free public feeds
(abuse.ch, CISA KEV, community YARA, …). It also re-pins the
`sigpack/tp/trusted_roots.txt` baseline (SHA-256 fingerprints of the
Mozilla root bundle) that the Unix certstore-lite scanner checks PEM
roots against. Two optional keyed feeds are
enabled purely via environment variables — never config files:

```
set CORVUS_THREATFOX_KEY=...   # abuse.ch ThreatFox full export (zip)
set CORVUS_PULSEDIVE_KEY=...   # Pulsedive high-risk IOC explore feed
```

Empty/unset → the feed is skipped with a notice and zero network calls.

Signature revocation is offline-first and manual: optionally curate
`sigpack/tp/revoked_certs.txt` (one SHA-1 signer thumbprint per line) —
listed certificates lose their trusted-signature benefits during scans.

## Collector matrix

| Collector | Win | Nix | Finds |
|---|---|---|---|
| file_scanner | ✓ | ✓ | hash IOCs, string sigs, PE entropy/packer/RWX, installer awareness |
| network | ✓ | ✓ | malicious IP/Tor conns, LOLBin callouts, user-path conns |
| ports | ✓ | ✓ | RAT/backdoor listeners |
| process | ✓ | ✓ | LOLBin cmdline abuse, encoded payloads |
| persistence | ✓ | ✓ | Run keys / cron+systemd / LaunchAgents |
| schedtask | ✓ | – | hidden/elevated LOLBin tasks (XML) |
| hosts | ✓ | ✓ | DNS hijack entries |
| dns | ✓ | – | cache IOCs, DGA/tunneling heuristics |
| eventlog | ✓ | – | brute force, log clearing, new services, PS blocks |
| usb | ✓ | ✓ | BadUSB hardware table; storage history (Win), live devices via sysfs/ioreg (Linux/macOS) |
| attack_vector | ✓ | ✓ | weaponised .lnk, ISO/VHD, CHM context, XLL |
| browser | ✓ | ✓ | risky-permission / sideloaded extensions |
| credential | ✓ | – | key/cloud files, Wi-Fi+VNC+PuTTY presence-only |
| service | ✓ | – | suspicious ImagePath, user-writable services |
| secconfig | ✓ | – | firewall/UAC/RDP/SMBv1/BitLocker/LSASS/VSS… |
| certstore | ✓ | ✓ | rogue/self-signed CAs (Win); expired + weak-algorithm PEM bundle audit (Linux/macOS) |
| vuln | ✓ | ✓ | offline CVE matching; Linux dpkg/rpm inventory vs CVE DB + CISA KEV feed |
| prefetch | ✓ | – | attack-tool execution evidence |
| amcache | ✓ | – | UserAssist ROT13, BAM/DAM, MUICache |
| memscan | ✓ | – | RWX regions, JIT allowlist, trusted downgrade |

Plus the **correlation engine**: cross-collector chains (e.g. malicious
C2 connection + live persistence ⇒ *Active C2 Implant*).

## False-positive philosophy

- Signature-aware everywhere: trusted-signed installers/heuristics are
  suppressed or downgraded to INFO with an explicit reason.
- Installer-framework awareness (NSIS/Inno/InstallShield/…) — compressed
  payloads are by design.
- Per-name and per-hash deduplication; confidence 0-100 per finding.
- Existence-only credential checks — secret values are NEVER read.
- Read-only scan: Corvus never modifies system state.

## Intel sources & roadmap

- YARA integration (cgo, needs C toolchain)
- Linux/macOS collectors for eventlog/persistence parity
- corvus-intel community feed repo (minisign-signed packs)
- Per-org allowlists (`sigpack/fp/`)

## Distribution Packages

| Package | YARA engine | Notes |
|---|---|---|
| corvus_windows_amd64 | yes (static) | full detection depth |
| corvus_linux_amd64 | no | hash IOC + string sigs; all other collectors active |
| corvus_darwin_arm64 / amd64 | no | hash IOC + string sigs |

Unix binaries: `chmod +x corvus` after extracting (zip does not preserve
the exec bit), run from the folder containing sigpack/.
