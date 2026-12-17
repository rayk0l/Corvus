---
name: cross-platform-verification
description: Use when changing Corvus files with _windows/_linux/_darwin/_unix/_stub suffixes, build tags (including yara), core.ModuleSupported, or platform claims in README/collector docs. Defines which cross-OS checks to run and how to report compiled versus executed.
---

# Cross-Platform Verification

Windows matures first; Linux and macOS are strategic first-class targets.
"It compiles" is not "it was validated".

## When editing platform code

1. List every implementation and stub for the package (`ls` the directory;
   check `//go:build` lines). A changed signature must change in all of them.
2. Keep `core.ModuleSupported` and the README collector matrix in step.
3. Prefer an OS-native evidence source over imitating a Windows artifact.
4. Put pure parsing in untagged files so it is testable on every host.

## Required checks

```bash
gofmt -l $(git ls-files '*.go')
go vet ./...
GOOS=linux  go vet ./...
GOOS=darwin go vet ./...
GOOS=windows go vet ./...
go vet -tags yara ./...
GOOS=linux  go vet -tags yara ./...
go test ./... -count=1
go test -race ./internal/core/... -count=1   # where cgo/race is available
```

CI runs the same matrix (`.github/workflows/ci.yml`: yara-tag jobs and gofmt).

## Reporting

State per platform whether code was executed (tests ran on that OS, live
scan) or only cross-compiled/vetted. Tests behind a build tag for another OS
did not run on this host; say so. The YARA engine tests skip when `yara.exe` is
not available; say so too. Record unavoidable parity gaps in
`docs/product/collector-map.md`.
