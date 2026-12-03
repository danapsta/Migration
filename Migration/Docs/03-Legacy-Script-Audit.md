# Legacy Toolkit Audit

Audit of the existing migration toolkit and the PowerShell fragments embedded in the original
guide. The purpose is to record what changed and why, so a decision is not relitigated on a
future engagement.

**PowerShell floor: 4.0.** The replacement discovery script has to run on Server 2012 R2, so
it cannot use `Get-LocalUser`, `Get-TimeZone`, `Get-Printer -Full`, PowerShell classes, or
`Get-Service`'s `StartType` property. It falls back to ADSI, the registry, `fsutil`, and WMI
where needed and records the reduced fidelity in the ledger. This is the same constraint the
original toolkit worked under, so nothing here asks more of the source than the old scripts
did.

## Repository architecture

Structure observed: `Download-Export.bat` and `Upload-Import.bat` at the root, driving
per-function folders (`DHCP`, `Fileshare`, `Information_Export`, `Printers`, `Roles`, `bin`).
Single commit, no tagged version, `.DS_Store` committed.

| Finding | Severity | Detail |
|---|---|---|
| Self-modifying wrapper | **Bug** | `Download-Export.bat` writes `cd %CD%` to `bin\append`, concatenates `Download-From-Old.bat` onto it, deletes the original, and renames. The repo copy is permanently mutated after the first run. A second run from a different path double-appends or fails. Any tech who copies an already-used folder to the next client inherits the previous client's path. |
| No completeness signal | **High** | If a collector fails, the section is simply missing from the output. There is no way to distinguish "the client has no printers" from "the printer export crashed". |
| Flat text output | **High** | `Server_Information.txt` is human-readable only. It cannot be parsed, diffed between runs, or fed to anything downstream without re-reading it by eye. |
| No versioning | **Medium** | No way to tell which toolkit version produced a given output, which matters when reviewing an engagement months later. |
| Batch wrapping PowerShell | **Medium** | Adds a layer with no benefit. Elevation and execution policy are both handled better from PowerShell directly. |
| Export and import coupled | **Medium** | The same toolkit exports from the source and imports to the destination. Discovery should be read-only and independently runnable, including on servers nobody is migrating yet. |

**Decision: replace the wrapper architecture.** Discovery becomes one signed-nothing,
writes-nothing-outside-its-output-folder PowerShell script producing JSON, Markdown, and raw
vendor exports. Import becomes generated per-engagement scripts reviewed before running,
rather than a fixed importer.

## Per-collector audit

| Old collector | Verdict | Reason |
|---|---|---|
| Installed roles and features | **Keep, narrow the use** | `Get-WindowsFeature` is correct. The problem was downstream: the importer blanket-installed everything the source had, dragging forward unused roles. Now selective. |
| Network adapter information | **Replace** | `Get-WmiObject` is deprecated but was a reasonable choice when the toolkit was written and the fleet was 2012 R2. `Get-CimInstance` and the `NetAdapter` module both exist on 2012 R2, so there is no compatibility reason to keep it. `$Network.IPAddress[0]` throws on adapters with no address. The `DnsObtainedFromDhcp` logic is wrong — `FullDNSRegistrationEnabled` describes dynamic DNS registration, not the source of the DNS server list. Misses disabled adapters, teams, VLAN tags, MTU, persistent routes, and the hosts file. |
| GPO search | **Replace** | The UNC regex `\\\\[^\\]+\\[^\\]+` stops after two path segments, so `\\SRV\Data\Finance\Reports` is captured as `\\SRV\Data`. It only inspects GPOs whose XML contains the literal strings `Drive Map` or `Printers Connections`, so folder redirection, logon and startup scripts, GPP scheduled tasks, shortcuts, registry preferences, and MSI deployment are all invisible. It does not record whether the GPO is actually linked anywhere, and it does not check whether the matched path refers to *this* server. |
| Startup script search | **Replace** | Queries only `scriptPath`. Misses `homeDirectory`, `homeDrive`, `profilePath`, `msTSHomeDirectory`, `msTSProfilePath`, and GPO-delivered scripts, which is where most logon scripts actually live now. Does not read the script bodies in SYSVOL to find server references inside them. |
| Disk information | **Replace** | `Get-PSDrive -PSProvider FileSystem` returns mapped network drives and provider drives, and `Get-Volume -DriveLetter` then fails on them. Misses mount points, allocation unit size, partition style, deduplication savings, BitLocker state, and shadow copy configuration — all of which change how you size and build the destination. |
| Free IP information | **Replace outright** | Marked "still in progress, too dangerous" in the guide, and correctly so. A full-subnet ping sweep is slow, triggers security tooling, and misses anything that does not answer ICMP. |
| Home folder configurations | **Keep the query, formalize the output** | The query is correct. What was missing is a machine-readable manifest and a matching restore script. "Make a note of the command output" is not a rollback plan. |
| Installed applications | **Replace** | Reads only `HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall`. On a 64-bit OS this makes every 32-bit application invisible — `WOW6432Node` is not checked. Per-user installs under loaded user hives are also missed. |
| Services list | **Keep the idea, modernize** | `Get-WmiObject Win32_Service` becomes `Get-CimInstance`. Add the logon account, binary path, start mode, and a flag for services running under named domain accounts, which are a migration item in their own right. |
| Printer export (`printbrm`) | **Keep unchanged** | Still the correct and supported mechanism. Nothing better has replaced it. |
| DHCP export | **Replace mechanism** | `Export-DhcpServer` and `Import-DhcpServer` are the supported cmdlets and handle server-level options, policies, failover relationships, and optionally leases. Keep the native export as a raw artifact alongside the parsed JSON. |
| File share registry key | **Demote to fallback** | See below. v2 still exports it and generates a remapped fallback (`02b-*`). |

### The free-IP replacement

Do not sweep. Every address in use is already recorded somewhere authoritative:

```powershell
$dhcp = Get-DhcpServerv4Scope | ForEach-Object { Get-DhcpServerv4Lease -ScopeId $_.ScopeId } |
        Select-Object -ExpandProperty IPAddress
$dns  = Get-DnsServerZone | Where-Object { -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated } |
        ForEach-Object { Get-DnsServerResourceRecord -ZoneName $_.ZoneName -RRType A } |
        ForEach-Object { $_.RecordData.IPv4Address.IPAddressToString }
$arp  = (Get-NetNeighbor -AddressFamily IPv4 | Where-Object State -ne 'Unreachable').IPAddress
$used = @($dhcp + $dns + $arp) | Sort-Object -Unique
```

Cross-reference the result against IT Glue and the DHCP exclusion ranges, then pick from the
gaps. Faster, quieter, and it catches statically assigned devices that are powered off, which
a ping sweep never will.

### The file share registry key

The old process exports `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares` from the
source and imports it on the destination. Demoted from the default to a fallback, for four reasons:

1. It requires a reboot to take effect.
2. It enables every share the moment it takes effect, regardless of whether the data has
   finished copying. The guide acknowledges this and calls the risk unlikely, which it is,
   but it is an avoidable risk with no upside.
3. Remapping paths means hand-editing registry values under time pressure. Every consolidation
   decision becomes a manual edit at exactly the wrong moment.
4. It is not idempotent and not reviewable. You cannot diff it or dry-run it.

Replacement: generate a `New-SmbShare` / `Grant-SmbShareAccess` script from the discovery
output. Reviewable before it runs, no reboot, path remapping is a find-and-replace in a text
file, and it can be run before the data lands because a share nobody has been told about is
not a risk.

v2 keeps the old method available for the cases where it is still the quickest route (dozens of
shares with odd flags). Discovery saves `raw\lanmanserver-shares.reg`; the generator decodes each
share's `REG_MULTI_SZ`, rewrites `Path=` from `00-Share-Map.csv`, drops role-managed shares, and
writes `02b-Shares-Registry-Fallback.reg` with `02b-Import-Shares-Registry.cmd`, which carries the
go-live and restart warnings. Reasons 3 and 4 no longer apply; reasons 1 and 2 still do.

## Coverage gaps in the old process

None of the following were collected. Each one has generated a post-migration ticket at some
point in a career:

Certificates in the machine store and their SANs · scheduled tasks and their run-as accounts ·
IIS sites, bindings, and application pool identities · SQL Server instances and database file
paths · ODBC data sources · SPNs registered against the computer object · service accounts and
gMSAs · DFS namespaces and replication groups · FSRM quotas and file screens · shadow copy
schedules · deduplication state and savings · SMB signing, encryption, and SMB1 status · live
SMB sessions and open files showing who actually consumes the server · DNS records anywhere
in the zone pointing at this server's name or IP · custom firewall rules · local groups and
their members · time source hierarchy · Windows activation channel · Kerberos encryption type
posture across users and computers.

The last one is new. It did not matter before Server 2025.

## What carried forward unchanged

Worth stating explicitly, because most of the original guide is sound:

- The DHCP lease-shortening strategy ahead of cutover. Correct then, correct now.
- The `/MIR` warning. Should never be softened.
- Keeping the old server powered on after cutover rather than deleting it.
- Not scheduling cutover on a Friday.
- Telling the client to expect a painful morning. Setting that expectation is worth more than
  most of the technical preparation.
- The DFSR migration procedure, unchanged and still needed. With 2012 R2 in scope as a source,
  FRS is a live possibility rather than a historical one, and the procedure is now Phase 0.5
  of the playbook with its own change window rather than a step inside migration night.

## Resolved in v2

How each finding above is handled in the merged toolkit (v2.0.0).

| Finding | Resolved in v2 |
|---|---|
| Self-modifying wrapper | `Start-Migration.bat` elevates through `%~dp0` and never writes to itself. Quoted paths, so folders with spaces work. `Export.bat` / `Import.bat` remain as thin shims for the old double-click habit. |
| UTF-8 BOM in `Upload-To-New.bat` | Every `.bat`/`.cmd`, shipped or generated, is ASCII, CRLF and BOM-free. `Tests\Invoke-KitTests.ps1` fails the build otherwise, and `.gitattributes` stores files byte-for-byte. |
| `netsh ... -Verb RunAs`, unquoted paths | Gone. Everything runs inside one elevated session. |
| No completeness signal | Every collector writes a ledger row (Collected / Skipped / Empty / Partial / Failed) to `LEDGER.md`. |
| Flat text output | `discovery.json`, plus a per-section `sections\NN-Key.json` that is re-read to verify it (CliXml fallback), CSV sidecars and Markdown summaries. Works around the PowerShell 4.0 `ConvertTo-Json` data loss and the 2 MB `ConvertFrom-Json` limit. |
| No versioning | One version constant in `Lib\MigrationKit.psm1`, stamped into every output and generated script. |
| Export and import coupled | Discovery is read-only. Import is a generated, reviewed plan (`import-plan.json`) that menu 3 runs one confirmed step at a time. |
| Roles blanket-installed | `01-Install-Roles.ps1` lists exact feature names; only core roles are uncommented. |
| Substring role matching | Exact `Get-WindowsFeature` names, from `raw\roles-installed.txt` and the JSON. |
| Network adapter bugs | CIM with WMI fallback; addresses, prefix, gateway, DNS source, VLAN, MAC and link speed per adapter. Prefix and adapter feed strategy A. |
| GPO search | Full GPO XML parse: drive and printer maps with full paths, link state, scripts. Proposed path changes in `15-GPO-Map-Changes.csv`. |
| Startup script search | All AD path attributes, including `msTS*`, plus SYSVOL script bodies (NETLOGON and `Policies\*\Scripts`). |
| Disk information | Volumes, allocation unit, dedup, shadow-copy schedules, physical disks. |
| Free IP ping sweep | `IpInventory` collector: DHCP leases and reservations, DNS A records and the ARP cache, then free ranges outside the DHCP pools. No ICMP. |
| Home folder rollback | `08-Export-HomeManifest.ps1` / `10-Restore-HomeManifest.ps1`, including the RDS attributes. |
| 32-bit applications missed | 64-bit and `WOW6432Node` uninstall keys. |
| DHCP mechanism | `Export-DhcpServer` with a `netsh dhcp server export` fallback; `11-Import-DHCP.ps1` leaves scopes inactive and sets option 6 to a list. |
| Share registry key | Default is the generated `New-SmbShare` script; the registry import is the remapped `02b` fallback. |
| Coverage gaps | All listed items are collected, plus certificate SANs, DFSR backlog, NTFS ACL depth (`-AclDepth`), BMC / hardware facts, and CA / NPS companions. |
| No new-hardware documentation | `Invoke-ServerBaseline.ps1`: checklist, ITGlue Configuration export, and `-CompareTo` verification against the source discovery. |
