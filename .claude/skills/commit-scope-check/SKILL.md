---
name: commit-scope-check
description: Use before committing, opening a PR or merging Corvus changes. Checks bounded scope, private data and artifacts, line endings, and runs the verification set.
---

# Commit Scope Check

1. `git status --short` and `git diff --stat`: every file belongs to the stated
   change. Unrelated edits stay out (stage paths explicitly, never `git add -A`
   blindly).
2. No reports (`*.html`, `report*.json`), endpoint evidence, `.local/`, keys
   (`*.key`, `*.pem`), binaries, caches or `dist/`.
3. Line endings follow `.gitattributes` (`*.go` LF, `*.bat`/`*.ps1` CRLF);
   `git diff --check` is clean and there is no whole-file EOL churn.
4. Verification: gofmt, `go vet` for windows/linux/darwin and `-tags yara`,
   `go test ./... -count=1` (see `cross-platform-verification`).
5. Docs changed with behavior: README collector matrix, `evidence-model.md`,
   `collector-map.md`.
6. Message says what changed and why, and what was not verified.
7. Commit only when the owner asks. No history rewrite, force push or deletion
   of tracked content without separate approval.
