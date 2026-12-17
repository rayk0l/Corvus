#requires -Version 5.1
<#
.SYNOPSIS
  Locale validation for the Windows security-config and DNS collectors.

.DESCRIPTION
  Read-only. Runs only security_config_scanner and dns_scanner and prints
  aggregates: locale, ipconfig /displaydns label names (never values),
  collector status and finding titles. Raw reports contain endpoint data
  and are written to -OutDir, which must be outside the repository.

  Procedure and expected results: docs/validation/locale-validation.md.

.EXAMPLE
  .\validate-locale.ps1 -Corvus .\corvus.exe -Sigpack .\sigpack -OutDir C:\CorvusLocale\run
#>
param(
    [Parameter(Mandatory)] [string] $Corvus,
    [Parameter(Mandatory)] [string] $Sigpack,
    [Parameter(Mandatory)] [string] $OutDir
)
$ErrorActionPreference = 'Stop'

$p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $elevated) {
    throw "Not elevated. Open PowerShell with 'Run as administrator' and run this script again."
}
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "UI culture: $((Get-UICulture).Name) | culture: $((Get-Culture).Name) | OS language: $($os.OSLanguage) | $($os.Caption) $($os.Version)"

Write-Host "`n--- ipconfig /displaydns field labels (no values) ---"
$null = Resolve-DnsName example.com -Type A -ErrorAction SilentlyContinue
ipconfig /displaydns | ForEach-Object {
    $i = $_.IndexOf(':')
    if ($i -gt 0 -and $_.Substring(0, $i).Contains('. .')) { $_.Substring(0, $i).Trim(' .') }
} | Group-Object | Sort-Object Count -Descending | Select-Object -First 10 |
    ForEach-Object { Write-Host ("  {0,5}  {1}" -f $_.Count, $_.Name) }

if (Test-Path -LiteralPath $OutDir) { Remove-Item -Recurse -Force -LiteralPath $OutDir }
New-Item -ItemType Directory -Path $OutDir | Out-Null
# PS 5.1 wraps native stderr lines in error records; keep them from stopping the script.
$ErrorActionPreference = 'Continue'
$console = & $Corvus -modules 'security_config_scanner,dns_scanner' -sigpack $Sigpack -o $OutDir 2>&1 | Out-String
$ErrorActionPreference = 'Stop'

$json = Get-ChildItem -LiteralPath $OutDir -Filter 'corvus_report_*.json' | Select-Object -First 1
if (-not $json) { throw "Corvus produced no JSON report in $OutDir" }
$rep = Get-Content -Raw -LiteralPath $json.FullName | ConvertFrom-Json

Write-Host "`n--- collectors (report privilege: $($rep.privilege)) ---"
$rep.collectors | Where-Object { $_.scanner -in 'security_config_scanner', 'dns_scanner' } |
    ForEach-Object { Write-Host "  $($_.scanner): $($_.status)  $($_.error)" }

Write-Host "`n--- security_config findings ---"
$rep.findings | Where-Object module -eq 'security_config_scanner' |
    ForEach-Object { Write-Host "  $($_.evidence_class) $($_.risk) $($_.title)" }

Write-Host "`n--- dns findings by kind ---"
$rep.findings | Where-Object module -eq 'dns_scanner' | Group-Object kind |
    ForEach-Object { Write-Host "  $($_.Count)  $($_.Name)" }

$m = [regex]::Match($console, '\[i\] (\d+) cached DNS entries')
Write-Host "`nDNS cache names parsed by Corvus: $(if ($m.Success) { $m.Groups[1].Value } else { 'not printed (collector did not reach parsing or rejected the format)' })"
