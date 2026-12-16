# Building Corvus

Corvus is a Go application. Run unit tests with `go test ./... -count=1` and
build the default scanner with `scripts/build.bat` on Windows or
`go build ./cmd/corvus` on other supported hosts.

The Windows YARA build uses `CGO_ENABLED=0`, the `yara` build tag, and a
process-isolated official `yara.exe` whose SHA-256 is pinned into Corvus.
Provision the development sidecar with `scripts/setup-yara-toolchain.ps1` and
build it with `scripts/build.bat yara`. The Windows pilot package is built by
`scripts/build.bat package`, which calls `scripts/package-windows-pilot.ps1`.
It requires a clean, named commit; `CORVUS_VERSION` (`major.minor.patch`);
`CORVUS_YARA_EXE`; `CORVUS_YARA_SOURCE_DIR` (clean local checkout of the
official source commit); `CORVUS_YARA_PROVENANCE`; `CORVUS_YARA_LICENSE`;
`CORVUS_SIGPACK_SIGNING_KEY` outside the repository; and
`CORVUS_SIGPACK_PUBLIC_KEY`. Set `CORVUS_RELEASE_COMMIT` to the full commit
SHA and optionally `CORVUS_RELEASE_OUTPUT` to a restricted output directory.
The provenance JSON must contain `source_url`, `source_commit`, `version`,
`license_spdx`, `sha256`, and `license_sha256`. The gate validates the sidecar
identity, curated rule set, signed manifest, scanner compatibility, YARA build
tests, a YARA smoke fixture, and staged file ACLs. The archive writer uses
sorted entries and the commit timestamp for repeatable ZIP bytes. It prints scanner and
archive SHA-256 values. Packaging cannot complete without the external key,
provenance, and restricted staging ACLs. Build products belong outside source
control and are never source inputs.

Windows starts the sidecar and opens rule sources by path. Corvus verifies
their pinned identities before and after each invocation, but those checks do
not make the intervening path opens atomic. Deployment must deny lower-trust
principals write access to the Corvus directory, `yara.exe`, and the active
sigpack tree. ZIP extraction inherits the destination ACL, so verify the
extracted tree before using the scanner on another endpoint.

The scanner is offline-first. It does not download IOC or YARA content.
