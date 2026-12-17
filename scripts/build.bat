@echo off
REM ============================================
REM  Corvus build script
REM
REM  scripts\build.bat            -> plain build (no YARA, no cgo)
REM  scripts\build.bat yara       -> build with process-isolated YARA support
REM  scripts\build.bat package    -> gated Windows pilot packaging
REM  scripts\build.bat package-all-> outside Windows pilot scope
REM
REM  YARA prerequisite: official yara.exe built by setup-yara-toolchain.ps1.
REM  The executable hash is pinned into corvus.exe. Runtime resolution prefers
REM  an adjacent yara.exe and falls back to PATH; both must match that hash.
REM ============================================
setlocal

cd /d "%~dp0.."
set "GO=go"
if not exist "%GO%" if exist "C:\Program Files\Go\bin\go.exe" set "GO=C:\Program Files\Go\bin\go.exe"
echo [*] Using go: %GO%

if "%CORVUS_VERSION%"=="" set "CORVUS_VERSION=dev"
if "%CORVUS_BUILD_COMMIT%"=="" for /f %%i in ('git rev-parse --short HEAD 2^>nul') do set "CORVUS_BUILD_COMMIT=%%i"
set "CORVUS_LDFLAGS=-s -w -X main.version=%CORVUS_VERSION% -X main.buildCommit=%CORVUS_BUILD_COMMIT%"
if not "%CORVUS_SIGPACK_PUBLIC_KEY%"=="" set "CORVUS_LDFLAGS=%CORVUS_LDFLAGS% -X main.sigpackPublicKey=%CORVUS_SIGPACK_PUBLIC_KEY% -X main.requireSignedSigpack=true"

if /i "%1"=="yara" goto :yara
if /i "%1"=="package" goto :package_pilot
if /i "%1"=="package-all" goto :packaging_blocked

echo [*] Building Corvus (no YARA)...
"%GO%" build -trimpath -ldflags "%CORVUS_LDFLAGS%" -o corvus.exe ./cmd/corvus
goto :done

:yara
call :yara_build
goto :done

:packaging_blocked
echo [!] Multi-platform packaging is outside the Windows pilot scope.
exit /b 1

:package_pilot
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package-windows-pilot.ps1
exit /b %ERRORLEVEL%

:yara_build
echo [*] Building Corvus with process-isolated YARA support...
if "%CORVUS_YARA_EXE%"=="" set "CORVUS_YARA_EXE=C:\devlibs\yara\bin\yara.exe"
if not exist "%CORVUS_YARA_EXE%" (
  echo [!] YARA sidecar not found: %CORVUS_YARA_EXE%
  exit /b 1
)
if "%CORVUS_YARA_SHA256%"=="" for /f %%i in ('powershell -NoProfile -Command "(Get-FileHash -Algorithm SHA256 -LiteralPath '%CORVUS_YARA_EXE%').Hash.ToLowerInvariant()"') do set "CORVUS_YARA_SHA256=%%i"
if "%CORVUS_YARA_SHA256%"=="" (
  echo [!] Could not calculate YARA sidecar SHA-256
  exit /b 1
)
set CGO_ENABLED=0
set "YARA_LDFLAGS=%CORVUS_LDFLAGS% -X main.yaraExecutableSHA256=%CORVUS_YARA_SHA256%"
"%GO%" build -trimpath -ldflags "%YARA_LDFLAGS%" -tags yara -o corvus.exe ./cmd/corvus
goto :eof

:done
if not errorlevel 1 if exist corvus.exe (
  echo [+] Build OK: corvus.exe
) else (
  echo [!] Build FAILED
  exit /b 1
)
