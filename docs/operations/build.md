# Building Corvus

Corvus is a Go application. Run unit tests with `go test ./... -count=1` and
build the default scanner with `scripts/build.bat` on Windows or
`go build ./cmd/corvus` on other supported hosts.

The production Windows package enables CGO and the `yara` build tag. Its pinned
native toolchain is provisioned by `scripts/setup-yara-toolchain.ps1`. Release
packaging additionally requires a separately supplied, signed sigpack. Build
products belong in `dist/` and are never source inputs.

The scanner is offline-first. It does not download IOC or YARA content.
