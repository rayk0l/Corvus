# Corvus — Cross-Platform Endpoint Threat Scanner

**Portable endpoint threat detection for Windows, Linux and macOS.**
Drop the folder on any machine, run as Administrator/root, get an HTML
report with a verdict, coverage, and MITRE ATT&CK mapping. No installation,
no agent, no internet required.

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
`.json` (machine-readable, diff-friendly). Report schema 3.1 adds optional,
source-qualified process identity and observation-time fields.

## Deployment layout

```
corvus-folder/
├── corvus(.exe)          # static binary
└── sigpack/
    └── tp/               # intel: bad_ips/hashes/domains/tor_exits.txt,
                          # malware_signatures.json, cve_database.json
```

Without sigpack all behavioural checks still run; IOC layers just have
no data (a loud warning prints). See [Building Corvus](docs/operations/build.md)
for Go 1.25 build and release entry points. Keep reports, keys, caches, and
engineering evidence out of Git as described in
[Local and Private Data](docs/operations/local-data.md).

The reproducible schema 3.1 clean-host measurement workflow is documented in
[Clean-host baseline protocol](docs/validation/clean-host-baseline.md).

## Content packs

Corvus only consumes content from the local `sigpack/` directory. The scanner
does not download or refresh IOC and YARA data. Production packaging requires
a separately supplied, signed pack; the release artifact is not a source input.

Signature revocation is offline-first and manual: optionally curate
`sigpack/tp/revoked_certs.txt` (one SHA-1 signer thumbprint per line) —
listed certificates lose their trusted-signature benefits during scans.

## Collector matrix

| Collector | Win | Nix | Finds |
|---|---|---|---|
| file_scanner | ✓ | ✓ | hash IOCs, string sigs, PE entropy/packer/RWX, installer awareness |
| network | ✓ | ✓ | threat-intelligence/Tor peer matches, dual-use process peers, user-location process peers |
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

The **correlation engine** is currently limited to constrained, factual
host-level observations. Process-instance linkage and evidence-dependence
primitives are available, but entity-linked attack stories remain suspended
until individual rules satisfy their evidence and relationship gates.

## False-positive philosophy

- Signature-aware everywhere: trusted-signed installers/heuristics are
  suppressed or downgraded to INFO with an explicit reason.
- Installer-framework awareness (NSIS/Inno/InstallShield/…) — compressed
  payloads are by design.
- Collector-specific deduplication preserves distinct process instances and raw
  observations; confidence 0-100 per finding.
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
