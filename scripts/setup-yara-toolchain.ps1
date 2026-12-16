<#
.SYNOPSIS
    One-time YARA toolchain setup for Corvus development builds (scripts\build.bat yara).

.DESCRIPTION
    Installs MSYS2 + UCRT64 toolchain and builds the official YARA CLI and
    libyara statically:
        libyara <version> --disable-shared --enable-static --without-crypto
        -> C:\devlibs\yara  (yara.exe is hash-pinned by scripts\build.bat)

    Idempotent: every step skips work already done. Re-run freely.
    Rebuild libyara with: .\scripts\setup-yara-toolchain.ps1 -Force

.PARAMETER YaraVersion
    YARA tag to build (default 4.5.8, matches current release notes).

.PARAMETER Msys2Root
    MSYS2 install root (default C:\msys64).

.PARAMETER InstallRoot
    Where libyara gets installed (default C:\devlibs\yara).

.EXAMPLE
    .\scripts\setup-yara-toolchain.ps1
#>
[CmdletBinding()]
param(
    [string]$YaraVersion = "4.5.8",
    [string]$Msys2Root = "C:\msys64",
    [string]$InstallRoot = "C:\devlibs\yara",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

function Step([string]$m) { Write-Host "[*] $m" }
function Ok([string]$m)   { Write-Host "[+] $m" }
function Fail([string]$m) { Write-Host "[!] $m"; exit 1 }

function Convert-ToMsysPath([string]$WinPath) {
    $drive = $WinPath.Substring(0, 1).ToLower()
    return "/" + $drive + $WinPath.Substring(2).Replace("\", "/")
}

function Invoke-Ucrt64([string]$BashCode) {
    & "$Msys2Root\usr\bin\bash.exe" -lc "export MSYSTEM=UCRT64; source /etc/profile; set -e; $BashCode"
    if ($LASTEXITCODE -ne 0) { Fail "UCRT64 command failed (exit $LASTEXITCODE): $($BashCode.Substring(0, [Math]::Min(80, $BashCode.Length)))..." }
}

Write-Host "=== Corvus YARA toolchain setup ==="
Write-Host "    MSYS2:       $Msys2Root"
Write-Host "    InstallRoot: $InstallRoot"
Write-Host "    YARA:        v$YaraVersion"
Write-Host ""

# --- 1. MSYS2 ---------------------------------------------------------------
if (-not (Test-Path "$Msys2Root\usr\bin\bash.exe")) {
    Step "MSYS2 not found, installing via winget..."
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Fail "winget not available. Install MSYS2 manually from https://www.msys2.org then re-run."
    }
    winget install --id MSYS2.MSYS2 --accept-source-agreements --accept-package-agreements
    if (-not (Test-Path "$Msys2Root\usr\bin\bash.exe")) {
        Fail "winget finished but $Msys2Root\usr\bin\bash.exe still missing."
    }
}
Ok "MSYS2 present"

# --- 2. Toolchain packages ---------------------------------------------------
Step "Ensuring UCRT64 toolchain packages (pacman --needed, safe to re-run)..."
$pkgs = "make git autoconf automake libtool m4 " +
        "mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-pkgconf mingw-w64-ucrt-x86_64-protobuf-c"
try {
    Invoke-Ucrt64 "pacman -S --needed --noconfirm $pkgs"
} catch {
    Fail "pacman failed ($_). On brand-new MSYS2 installs run once inside MSYS2: pacman-key --init && pacman-key --populate msys2"
}
Ok "Toolchain packages ready"

# --- 3+4. libyara: fetch -> bootstrap -> configure -> make -------------------
$prefix   = Convert-ToMsysPath $InstallRoot
$srcLinux = "/tmp/yara-build/yara-$YaraVersion"
$pcPath   = Join-Path $InstallRoot "lib\pkgconfig\yara.pc"

if ((Test-Path $pcPath) -and -not $Force) {
    Ok "libyara already installed at $InstallRoot (-Force rebuilds)"
} else {
    Step "Cloning YARA v$YaraVersion ..."
    $build = @'
set -e
rm -rf /tmp/yara-build
mkdir -p /tmp/yara-build
git clone --depth 1 --branch vYARAV https://github.com/VirusTotal/yara SRCDIR
cd SRCDIR
./bootstrap.sh > /tmp/yara-build/bootstrap.log 2>&1 || { cat /tmp/yara-build/bootstrap.log; exit 1; }
./configure --prefix=PREFIX --disable-shared --enable-static --without-crypto
make -j"$(nproc)"
make install
'@
    $build = $build.Replace("YARAV", $YaraVersion).Replace("SRCDIR", $srcLinux).Replace("PREFIX", $prefix)
    Step "Building libyara (bootstrap/configure/make) ..."
    Invoke-Ucrt64 $build
}
Ok "libyara built and installed"

# --- 5. Verification ----------------------------------------------------------
Step "Verifying installation ..."
foreach ($f in @(
    (Join-Path $InstallRoot "bin\yara.exe"),
    (Join-Path $InstallRoot "lib\pkgconfig\yara.pc"),
    (Join-Path $InstallRoot "lib\libyara.a"),
    (Join-Path $InstallRoot "include\yara.h"))) {
    if (-not (Test-Path $f)) { Fail "verification failed, missing: $f" }
}
if ((Test-Path (Join-Path $InstallRoot "bin\libyara.dll")) -or (Test-Path (Join-Path $InstallRoot "bin\yara.dll"))) {
    Fail "shared libyara found in bin\ -- build must be STATIC (--disable-shared)"
}
$ver = & "$Msys2Root\usr\bin\bash.exe" -lc "export MSYSTEM=UCRT64; source /etc/profile; PKG_CONFIG_PATH='$($prefix)/lib/pkgconfig' pkg-config --modversion yara"
if ("$ver".Trim() -ne $YaraVersion) { Fail "pkg-config reports '$ver', expected '$YaraVersion'" }

Ok "libyara.a static, yara.pc OK, version $ver"
Write-Host ""
Write-Host "=== Done. Next: scripts\build.bat yara (release packaging requires separately approved sidecar provenance and licensing) ==="
