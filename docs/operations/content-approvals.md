# Detection content approvals

Owner approvals required by the `ioc-content-governance` skill for changes to
`sigpack/tp` content. An agent may prepare and test a change; only the owner
approves it. One entry per approved change, newest first.

## 2026-12-17 — `sigpack/tp/bad_domains.txt`: remove shared platform hosts

- Change: commit `c42bc18` removed 13 shared multi-tenant platform hostnames
  (`codeload.github.com`, `docs.google.com`, `drive.google.com`,
  `firebasestorage.googleapis.com`, `gist.githubusercontent.com`,
  `github.com`, `media.githubusercontent.com`, `onedrive.live.com`,
  `pastebin.com`, `release-assets.githubusercontent.com`,
  `sites.google.com`, `storage.googleapis.com`, `www.dropbox.com`).
  The commit message says 14; the diff removes 13. The header count also
  dropped by 14 because it was one higher than the real entry count before
  the change (829731 entries, header 829732); after the change both are
  829718.
- Rationale: a domain IOC is matched against hostnames only. On a shared
  platform host the hostname cannot separate the malicious object from
  ordinary use of the service, so the entry yields findings on nearly every
  endpoint and carries no evidence. Tenant-scoped names stay valid IOCs.
- Guard: `internal/iocupdate` rejects these hosts on update
  (`rejectedIOCEntries`); `TestRepoBadDomainsContainNoSharedPlatformHosts`
  fails if one returns to the shipped list.
- Approval: approved by Burak, 2026-12-17.
