# Locale validation — security config and DNS collectors (Y2)

Status: **pending**. Not yet run on a non-English Windows display language.
Until it is, locale independence of these collectors is a design property
backed by unit tests, not an observed result.

## What is already verified

- Unit tests: security-config checks that fail produce no finding and make
  the collector `partial` (`failed` when no check runs); a failed or
  unparseable shadow-copy query never yields "No Volume Shadow Copies found".
- Unit tests: `ipconfig /displaydns` output that has record field lines but
  no recognized `Record Name` label fails the DNS collector instead of
  reporting an empty cache. The test fixture uses illustrative Turkish
  labels, not strings captured from Windows.
- English Windows 11 host, non-elevated: security config ran as `partial`
  with BitLocker, Secure Boot and Volume Shadow Copies named as unavailable
  (access denied); the previous build reported `success` for the same run.

## What remains to observe

| Collector | Assumption | Observed on non-English Windows? |
|---|---|---|
| `security_config_scanner` | Guest account found by RID 501 regardless of its localized name | No |
| `security_config_scanner` | `Get-NetFirewallProfile` profile names and `Get-MpPreference` property names are not localized | No |
| `security_config_scanner` | BitLocker enum names and the Secure Boot `PlatformNotSupportedException` type are not localized | No |
| `dns_scanner` | `ipconfig /displaydns` labels are localized, so the English parser reads no names | No |
| `dns_scanner` | Localized output still uses `. . . :` dot leaders, so the format guard fires | No |

If the `dns_scanner` row is confirmed, the collector fails visibly on that
language. That is honest but means no DNS coverage there; a
locale-independent source (for example the `MSFT_DNSClientCache` CIM class
behind `Get-DnsClientCache`) is the follow-up. That source returned zero
entries to a non-elevated session on the English test host, so it needs its
own empty-versus-unavailable design before adoption.

## Procedure

Use a lab VM whose Windows display language is Turkish (other non-English
languages are useful too). Do not use a customer endpoint.

1. Build Corvus from the commit under test and copy `corvus.exe`,
   `scripts/validate-locale.ps1` and `sigpack/` to the VM.
2. Open an elevated PowerShell and run:

   ```powershell
   .\validate-locale.ps1 -Corvus .\corvus.exe -Sigpack .\sigpack -OutDir C:\CorvusLocale\run
   ```

3. Keep the raw report under `C:\CorvusLocale` on the VM. It contains DNS
   cache names and host settings; never add it to the repository. The
   script prints aggregates only.

## Expected results

- `security_config_scanner` is `success`, or `partial` with each unavailable
  check named and a reason. No finding states a setting that was not read.
- The Guest account result matches `Get-LocalUser` on the VM.
- `dns_scanner` is either `success` with a non-zero parsed name count
  (labels were recognized) or `failed` with "output format is not supported".
  `success` with zero names while the label listing shows record fields is a
  defect.

Record the date, Windows build, display language, Corvus commit and the
printed aggregate in this file when the run is done.
