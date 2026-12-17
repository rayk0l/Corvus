# UNC path guard — lab validation (K3)

Goal: show that a full Corvus scan on Windows opens no SMB or WebDAV
connection when endpoint configuration references a network path.

> ⚠️ Lab only. The steps create a scheduled task and a service on the test VM.
> Neither is started, but both are persistence entries. Never run this on a
> production or customer endpoint.

## Setup

- Windows 10/11 lab VM, elevated PowerShell, Corvus built from the commit
  under test.
- `TARGET` is an IP address in the lab network that no one uses, for
  example `192.0.2.10` (TEST-NET-1). Use an IP, not a hostname, so DNS
  lookups do not muddy the capture.
- Built-in `pktmon`. Check its syntax on the VM with `pktmon filter add help`
  and `pktmon start help`; the commands below were written for current
  Windows 11 builds.

## 1. Plant references to network paths

```powershell
$T = "192.0.2.10"
schtasks /Create /TN CorvusUNCTest /SC ONCE /ST 23:59 /SD 01/01/2035 /RU SYSTEM /F `
  /TR "\\$T\share\powershell.exe -EncodedCommand SGVsbG8="
sc.exe create CorvusUNCTest binPath= "\\$T\users\svc.exe" start= demand
sc.exe create CorvusUNCDav binPath= "\\$T@SSL\DavWWWRoot\temp\svc.exe" start= demand
```

## 2. Prove the capture sees SMB (positive control)

```powershell
pktmon filter remove
pktmon filter add CorvusTarget -i $T
pktmon start --capture --file-name C:\lab\control.etl
Test-Path "\\$T\share\x.exe"   # expected to fail after a timeout
pktmon stop
pktmon etl2pcap C:\lab\control.etl --out C:\lab\control.pcapng
```

Expected result: the capture contains TCP SYN packets to `$T` on port 445
(and possibly 139/80). If it is empty, fix the capture before continuing:
the test below would prove nothing.

## 3. Scan under capture

```powershell
pktmon start --capture --file-name C:\lab\corvus.etl
.\corvus.exe -o C:\lab\reports
pktmon stop
pktmon etl2pcap C:\lab\corvus.etl --out C:\lab\corvus.pcapng
```

Pass criteria:

- `corvus.pcapng` contains no packet to or from `$T` (filter `ip.addr == $T`).
- The JSON report has a `scheduled_task_scanner` finding for
  `CorvusUNCTest` with `details.command_path_access` set to
  `network path, not accessed`.
- `service_scanner` reports `CorvusUNCTest` and `CorvusUNCDav` as
  "Service binary path not verified locally", with
  `details.binary_path_access` set to `network path, not accessed`, with no
  `signed` detail, and never as `UNSIGNED`.

Optional (needs symlink privilege): `New-Item -ItemType SymbolicLink -Path
C:\lab\remote -Target "\\$T\share"`, then point a service at
`C:\lab\remote\svc.exe`. The capture must stay empty and the finding must
carry `binary_path_access`. The `pathguard` unit test
`TestCheckRealLocalFilesystem` covers this case when run elevated.

## 4. Clean up

```powershell
schtasks /Delete /TN CorvusUNCTest /F
sc.exe delete CorvusUNCTest
sc.exe delete CorvusUNCDav
pktmon filter remove
```

Record the Windows build, Corvus commit and both capture summaries in the
pilot validation notes.
