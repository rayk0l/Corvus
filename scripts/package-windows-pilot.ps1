<#
Builds a Windows pilot from one clean, named commit. Required inputs are
provided as environment variables or matching parameters; signing material
and YARA provenance stay outside source control.
#>
[CmdletBinding()]
param(
    [string]$Commit = $env:CORVUS_RELEASE_COMMIT,
    [string]$Version = $env:CORVUS_VERSION,
    [string]$YaraExe = $env:CORVUS_YARA_EXE,
    [string]$YaraSourceDir = $env:CORVUS_YARA_SOURCE_DIR,
    [string]$YaraProvenance = $env:CORVUS_YARA_PROVENANCE,
    [string]$YaraLicense = $env:CORVUS_YARA_LICENSE,
    [string]$SigningKey = $env:CORVUS_SIGPACK_SIGNING_KEY,
    [string]$PublicKey = $env:CORVUS_SIGPACK_PUBLIC_KEY,
    [string]$OutputRoot = $env:CORVUS_RELEASE_OUTPUT
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Require([bool]$condition, [string]$message) {
    if (-not $condition) { throw $message }
}
function Digest([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Invoke-Go([string[]]$arguments) {
    & go @arguments
    if ($LASTEXITCODE -ne 0) { throw "go $($arguments -join ' ') failed ($LASTEXITCODE)" }
}
function Assert-RestrictedFiles([string]$root) {
    $broadSids = @('S-1-1-0','S-1-5-11','S-1-5-32-545')
    $writeMask = [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::AppendData -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions
    foreach ($item in @((Get-Item -LiteralPath $root)) + @(Get-ChildItem -LiteralPath $root -Recurse -Force)) {
        Require (-not $item.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) "Reparse point in release: $($item.FullName)"
        foreach ($rule in (Get-Acl -LiteralPath $item.FullName).Access) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { throw "Cannot resolve release ACL principal: $($rule.IdentityReference)" }
            Require (-not ($sid -in $broadSids -and ($rule.FileSystemRights -band $writeMask))) "Low-trust write permission on release file: $($item.FullName)"
        }
    }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $repo
try {
    Require ($Commit -match '^[0-9a-fA-F]{40}$') 'CORVUS_RELEASE_COMMIT must be a full commit SHA.'
    Require ($Version -match '^\d+\.\d+\.\d+$') 'CORVUS_VERSION must be major.minor.patch.'
    foreach ($name in @('YaraExe','YaraSourceDir','YaraProvenance','YaraLicense','SigningKey','PublicKey')) {
        Require (-not [string]::IsNullOrWhiteSpace((Get-Variable $name -ValueOnly))) "$name is required."
    }
    if ([string]::IsNullOrWhiteSpace($OutputRoot)) { $OutputRoot = Join-Path $repo 'dist' }
    $head = (& git rev-parse HEAD).Trim()
    Require ($LASTEXITCODE -eq 0 -and $head -eq $Commit.ToLowerInvariant()) 'The named commit must be HEAD.'
    $dirty = & git status --porcelain --untracked-files=all
    Require ($LASTEXITCODE -eq 0 -and -not $dirty) 'Working tree must be clean before packaging.'
    $signingPath = (Resolve-Path -LiteralPath $SigningKey).Path
    Require (-not $signingPath.StartsWith($repo + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) 'Private signing key must be outside the repository.'

    $provenance = Get-Content -LiteralPath $YaraProvenance -Raw | ConvertFrom-Json
    Require ($provenance.source_url -eq 'https://github.com/VirusTotal/yara') 'YARA source must be the official repository.'
    Require ($provenance.source_commit -match '^[0-9a-fA-F]{40}$') 'YARA source commit is required.'
    $sourceCommit = (& git -C $YaraSourceDir rev-parse HEAD).Trim()
    Require ($LASTEXITCODE -eq 0 -and $sourceCommit -eq $provenance.source_commit.ToLowerInvariant()) 'Local YARA source commit differs from provenance.'
    $sourceRemote = (& git -C $YaraSourceDir remote get-url origin).Trim()
    Require ($LASTEXITCODE -eq 0 -and $sourceRemote -in @('https://github.com/VirusTotal/yara','https://github.com/VirusTotal/yara.git')) 'Local YARA source origin is not official.'
    Require (-not (& git -C $YaraSourceDir status --porcelain --untracked-files=no)) 'Local YARA source is modified.'
    Require ($provenance.license_spdx -eq 'BSD-3-Clause') 'YARA license must be BSD-3-Clause.'
    Require ((Digest (Join-Path $YaraSourceDir 'COPYING')) -eq (Digest $YaraLicense)) 'YARA license does not match the source checkout.'
    Require ($provenance.sha256 -match '^[0-9a-fA-F]{64}$') 'YARA SHA-256 is required.'
    Require ((Digest $YaraExe) -eq $provenance.sha256.ToLowerInvariant()) 'YARA binary hash differs from provenance.'
    Require ((Digest $YaraLicense) -eq $provenance.license_sha256.ToLowerInvariant()) 'YARA license hash differs from provenance.'
    $yaraVersion = (& $YaraExe --version).Trim()
    Require ($LASTEXITCODE -eq 0 -and $yaraVersion -eq $provenance.version) 'YARA executable version differs from provenance.'

    $short = $Commit.Substring(0, 12)
    $work = Join-Path $OutputRoot "pilot-work-$Version-$short"
    Require (-not (Test-Path -LiteralPath $work)) "Release work directory already exists: $work"
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $archive = Join-Path $work 'source.zip'
    & git archive --format=zip "--output=$archive" $Commit
    Require ($LASTEXITCODE -eq 0) 'git archive failed.'
    $source = Join-Path $work 'source'
    Expand-Archive -LiteralPath $archive -DestinationPath $source
    $stage = Join-Path $work 'corvus_windows_amd64'
    $pack = Join-Path $stage 'sigpack'
    New-Item -ItemType Directory -Path (Join-Path $pack 'tp\yara') -Force | Out-Null

    $content = @('bad_ips.txt','bad_domains.txt','bad_hashes.txt','tor_exits.txt',
        'revoked_certs.txt','malware_signatures.json')
    foreach ($name in $content) {
        Copy-Item -LiteralPath (Join-Path $source "sigpack\tp\$name") -Destination (Join-Path $pack "tp\$name")
    }
    $rules = @('apt_rules.yar','malware_rules.yar','ransomware_rules.yar',
        'suspicious_indicators.yar','stealer_loader_rules.yar')
    foreach ($name in $rules) {
        Copy-Item -LiteralPath (Join-Path $source "sigpack\tp\yara\$name") -Destination (Join-Path $pack "tp\yara\$name")
    }
    Copy-Item -LiteralPath $YaraExe -Destination (Join-Path $stage 'yara.exe')
    Copy-Item -LiteralPath $YaraLicense -Destination (Join-Path $stage 'THIRD_PARTY_YARA_LICENSE.txt')
    Copy-Item -LiteralPath $YaraProvenance -Destination (Join-Path $stage 'yara-provenance.json')
    Copy-Item -LiteralPath (Join-Path $source 'README.md') -Destination $stage
    Copy-Item -LiteralPath (Join-Path $source 'LICENSE') -Destination $stage
    $regparserLicense = Join-Path (go env GOPATH) 'pkg\mod\www.velocidex.com\golang\regparser@v0.0.0-20250203141505-31e704a67ef7\LICENSE'
    Require (Test-Path -LiteralPath $regparserLicense) 'Pinned regparser license unavailable.'
    Copy-Item -LiteralPath $regparserLicense -Destination (Join-Path $stage 'THIRD_PARTY_REGPARSER_LICENSE.txt')

    $env:SOURCE_DATE_EPOCH = (& git log -1 --format=%ct $Commit).Trim()
    Push-Location $source
    try {
        Invoke-Go @('run','./cmd/sigpack','-dir',$pack,'-version',$Version,
            '-minimum-scanner',$Version,'-signing-key',$signingPath)
        Invoke-Go @('run','./cmd/sigpack','-verify','-dir',$pack,
            '-public-key',$PublicKey,'-scanner-version',$Version)
        Invoke-Go @('test','-tags','yara','./internal/collectors/filescan','-count=1')
        $ldflags = "-s -w -X main.version=$Version -X main.buildCommit=$Commit -X main.sigpackPublicKey=$PublicKey -X main.requireSignedSigpack=true -X main.yaraExecutableSHA256=$($provenance.sha256.ToLowerInvariant())"
        $env:CGO_ENABLED = '0'
        Invoke-Go @('build','-mod=readonly','-trimpath','-buildvcs=false','-tags','yara',
            '-ldflags',$ldflags,'-o',(Join-Path $stage 'corvus.exe'),'./cmd/corvus')
    } finally { Pop-Location }

    & (Join-Path $stage 'corvus.exe') -verify-sigpack -sigpack $pack
    Require ($LASTEXITCODE -eq 0) 'Staged scanner rejected the signed content pack.'
    $smokeRule = Join-Path $work 'smoke.yar'
    $smokeSample = Join-Path $work 'smoke.txt'
    Set-Content -LiteralPath $smokeRule -Value 'rule CorvusPilotSmoke { strings: $a = "CORVUS_PILOT_SMOKE" condition: $a }' -Encoding ascii
    Set-Content -LiteralPath $smokeSample -Value 'CORVUS_PILOT_SMOKE' -Encoding ascii
    $smoke = & (Join-Path $stage 'yara.exe') $smokeRule $smokeSample
    Require ($LASTEXITCODE -eq 0 -and ($smoke -join ' ') -match 'CorvusPilotSmoke') 'YARA smoke test failed.'
    foreach ($rule in $rules) {
        & (Join-Path $stage 'yara.exe') (Join-Path $pack "tp\yara\$rule") $smokeSample | Out-Null
        Require ($LASTEXITCODE -eq 0) "Curated YARA rule failed to compile: $rule"
    }

    Assert-RestrictedFiles $stage

    $zip = Join-Path $OutputRoot "corvus_windows_amd64_$Version`_$short.zip"
    Require (-not (Test-Path -LiteralPath $zip)) "Release archive already exists: $zip"
    Push-Location $source
    try { Invoke-Go @('run','./cmd/pilotzip','-dir',$stage,'-out',$zip,'-epoch',$env:SOURCE_DATE_EPOCH) }
    finally { Pop-Location }
    Write-Host "Pilot package: $zip"
    Write-Host "Package SHA-256: $(Digest $zip)"
    Write-Host "Scanner SHA-256: $(Digest (Join-Path $stage 'corvus.exe'))"
    Write-Host 'Extract into an administrator-controlled directory with no low-trust write access; verify ACLs before scanning.'
} finally { Pop-Location }
