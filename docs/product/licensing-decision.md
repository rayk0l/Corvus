# Licensing decision record

Status: **Pending** (owner decision, 2026-12-17). Legal review required
before any licence change or commercial distribution.

Owner: Burak Akgül (copyright holder). An agent may record facts and options
here; it cannot make or approve the licensing decision.

## Conflict

- `LICENSE` is MIT, unchanged since the first commit (`c0445a0`, 2026-08-26).
- The GitHub repository `rayk0l/Corvus` is public and reports MIT (verified
  2026-12-17 through the public GitHub API).
- `AGENTS.md` and `docs/product/product-doctrine.md` describe Corvus as
  proprietary/closed source.

Both statements cannot be true at once. Versions already published under MIT
remain MIT-licensed for anyone who obtained them; a later licence change
affects only later versions. This is general information, not legal advice.

## Third-party detection content

Tracked under `sigpack/tp/yara/community/` (counts verified 2026-12-17):

| Directory | Files | Licence markers found in rule files |
|---|---|---|
| `elastic/` | 1,041 | Elastic License v2 (1,040 files) |
| `neo23x0/` | 411 | Detection Rule License 1.1 (207 files across the tree); CC BY-NC 4.0 (6 files) |
| `reversinglabs/` | 311 | see per-file headers |

No `LICENSE` or `NOTICE` file accompanies these directories. CC BY-NC 4.0
forbids commercial use; the six affected files are
`apt_apt27_hyperbro.yar`, `apt_apt41.yar`, `apt_exile_rat.yar`,
`crime_malware_generic.yar`, `crime_nansh0u.yar` and `crime_xbash.yar` under
`neo23x0/`. Whether Elastic License v2 and DRL 1.1 content may ship inside a
commercial product, and with which notices, needs legal confirmation.

## Interim rules (in force until the decision)

1. Do not change `LICENSE` and do not describe Corvus as either open source or
   proprietary in new public material.
2. Community YARA content stays out of every release. The Windows pilot
   package (`scripts/package-windows-pilot.ps1`) copies only the five curated
   rule files; the legacy `build.bat` packaging paths that copied the whole
   `sigpack/` were removed. `-enable-community-yara` remains off by default.
3. Third-party binaries keep their own licence files in packages (YARA
   BSD-3-Clause, regparser).
4. Agents treat source, reports, keys and private content as confidential, as
   `AGENTS.md` already requires; that rule does not depend on this decision.

## Options

| Option | What changes | Consequences |
|---|---|---|
| Proprietary | `LICENSE` replaced with an all-rights-reserved notice; repository made private by the owner | Earlier MIT versions stay MIT; community content needs a commercial-use review or removal |
| Open source (MIT) | `AGENTS.md` and doctrine updated; `NOTICE` lists third-party content outside the MIT grant | Implementation and curated content become public by design; CC BY-NC files still cannot ship commercially |
| Source-available or dual licence | Custom terms | Requires drafting by counsel |

## Questions for legal review

- Effect of the existing public MIT grant on the intended business model.
- Conditions for redistributing Elastic License v2 and DRL 1.1 rules in a
  commercial endpoint product, including attribution and notice duties.
- Whether the public repository's current inclusion of community rules
  without a `NOTICE` meets their attribution terms.
- Handling of the six CC BY-NC 4.0 files (exclude or obtain permission).

## Closing this record

Record the decision, date and reviewer here, then update `LICENSE`,
`AGENTS.md`, `product-doctrine.md`, `README.md` and the package scripts in
one change.
