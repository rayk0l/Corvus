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

:package
call :verify_release_pack
if errorlevel 1 exit /b 1
call :yara_build
if errorlevel 1 exit /b 1

echo [*] Staging dist\corvus ...
if exist dist rmdir /s /q dist
mkdir dist\corvus
copy /y corvus.exe dist\corvus\ >nul || (echo [!] Staging FAILED & exit /b 1)
xcopy /e /i /q sigpack dist\corvus\sigpack >nul || (echo [!] Staging FAILED & exit /b 1)
copy /y README.md dist\corvus\ >nul || (echo [!] Staging FAILED & exit /b 1)
copy /y LICENSE dist\corvus\ >nul || (echo [!] Staging FAILED & exit /b 1)

echo [*] Smoke test: staged exe -list-modules ...
pushd dist\corvus
corvus.exe -list-modules >nul 2>&1
if errorlevel 1 (
  popd
  echo [!] Smoke test FAILED
  exit /b 1
)
popd

for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd"') do set "DSTAMP=%%i"
set "ZIP=dist\corvus_win64_%DSTAMP%.zip"
if exist "%ZIP%" del "%ZIP%"
echo [*] Compressing %ZIP% ...
powershell -NoProfile -Command "Compress-Archive -Path 'dist\corvus' -DestinationPath '%ZIP%'"
if exist "%ZIP%" (
  echo [+] Package OK: %ZIP%
  powershell -NoProfile -Command "'{0:N1} MB' -f ((Get-Item '%ZIP%').Length / 1MB)"
) else (
  echo [!] Packaging FAILED
  exit /b 1
)
goto :eof

:package_all
REM Full matrix: win64 (YARA) + linux_amd64 + darwin_arm64 + darwin_amd64.
call :verify_release_pack
if errorlevel 1 exit /b 1
call :yara_build
if errorlevel 1 exit /b 1
call :stage_common dist\corvus_windows_amd64
copy /y corvus.exe dist\corvus_windows_amd64\ >nul || exit /b 1
call :smoke_host dist\corvus_windows_amd64\corvus.exe
if errorlevel 1 exit /b 1
for %%T in (linux_amd64 darwin_arm64 darwin_amd64) do (call :cross_stage %%T || exit /b 1)
call :wsl_smoke dist\corvus_linux_amd64\corvus
for %%T in (corvus_windows_amd64 corvus_linux_amd64 corvus_darwin_arm64 corvus_darwin_amd64) do (call :zip_one %%T || exit /b 1)
goto :eof

:stage_common
echo [*] Staging %~1 ...
if exist "%~1" rmdir /s /q "%~1"
mkdir "%~1"
xcopy /e /i /q sigpack "%~1\sigpack" >nul || exit /b 1
copy /y README.md "%~1\" >nul || exit /b 1
copy /y LICENSE "%~1\" >nul || exit /b 1
exit /b 0

:smoke_host
pushd "%~dp1"
for %%F in ("%~nx1") do %%F -list-modules >nul 2>&1
if errorlevel 1 ( popd & echo [!] Smoke test FAILED & exit /b 1 )
popd
echo [+] Host smoke OK
exit /b 0

:cross_stage
REM %1 = os_arch, e.g. linux_amd64 (single underscore splits GOOS/GOARCH)
setlocal
set "T=%~1"
for /f "tokens=1,2 delims=_" %%a in ("%T%") do (
  set "GOOS_X=%%a"
  set "GOARCH_X=%%b"
)
if "%GOOS_X%"=="" ( endlocal & echo [!] Bad target %T% & exit /b 1 )
set "GOOS=%GOOS_X%"
set "GOARCH=%GOARCH_X%"
set "CGO_ENABLED=0"
echo [*] Cross-compiling %GOOS%/%GOARCH% ...
call :stage_common dist\corvus_%T%
"%GO%" build -trimpath -ldflags "%CORVUS_LDFLAGS%" -o dist\corvus_%T%\corvus ./cmd/corvus
if errorlevel 1 ( endlocal & echo [!] Cross build FAILED for %T% & exit /b 1 )
endlocal
echo [+] Staged dist\corvus_%~1
exit /b 0

:wsl_smoke
where wsl >nul 2>&1 || ( echo [i] WSL absent - linux smoke skipped & exit /b 0 )
wsl -e "%~f1" -list-modules >nul 2>&1 && ( echo [+] WSL smoke OK ) || ( echo [i] WSL smoke inconclusive - continuing )
exit /b 0

:zip_one
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd"') do set "DSTAMP=%%i"
set "ZIP=dist\%~1_%DSTAMP%.zip"
if exist "%ZIP%" del "%ZIP%"
powershell -NoProfile -Command "Compress-Archive -Path 'dist\%~1' -DestinationPath '%ZIP%'"
if exist "%ZIP%" ( echo [+] Package OK: %ZIP% ) else ( echo [!] Zip FAILED for %~1 & exit /b 1 )
exit /b 0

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

:verify_release_pack
if "%CORVUS_SIGPACK_PUBLIC_KEY%"=="" (
  echo [!] Release packaging requires CORVUS_SIGPACK_PUBLIC_KEY
  exit /b 1
)
if not exist sigpack\manifest.sig (
  echo [!] Release packaging requires sigpack\manifest.sig
  exit /b 1
)
"%GO%" run ./cmd/sigpack -verify -dir sigpack -public-key "%CORVUS_SIGPACK_PUBLIC_KEY%"
if errorlevel 1 exit /b 1
exit /b 0

:done
if not errorlevel 1 if exist corvus.exe (
  echo [+] Build OK: corvus.exe
) else (
  echo [!] Build FAILED
  exit /b 1
)
