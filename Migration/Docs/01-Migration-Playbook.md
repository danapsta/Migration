# Windows Server Migration Playbook

Sources: Server 2012 R2 and later. Targets: 2016, 2019, 2022, 2025. Assumes the source
server is both a domain controller and a file server, which is the common single-server case.

If the source is Server 2012 R2, read **Phase 0.5** before anything else. A 2012 R2 source
changes the shape of the project, not just its starting point.

The organizing principle is different from the old guide. The old guide is a linear task
list. This one is a set of phases with **entry gates** and a **declared rollback position**
at each gate. You should be able to stop at the end of any phase and know exactly what
backing out costs.

---

## Phase 0 — Pre-flight gates

Run these before quoting time. Any one of them failing changes the project.

| Gate | Check | Fails if |
|---|---|---|
| SYSVOL engine | `dfsrmig /getglobalstate` | Not `Eliminated`. FRS is not supported by any 2019+ DC. Realistic on a 2012 R2 source. |
| Functional level | `Get-ADForest \| Select ForestMode` / `Get-ADDomain \| Select DomainMode` | Below 2008 for a 2019/2022 DC. Below **2016** for a 2025 DC. |
| Upgrade path | Source OS versus target OS | A 2012 R2 domain cannot reach 2025 in one hop. See Phase 0.5. |
| PowerShell floor | `$PSVersionTable.PSVersion` | 4.0 on 2012 R2. Any script aimed at the source must run on it. |
| SMB1 | `Get-SmbServerConfiguration \| Select EnableSMB1Protocol` | Enabled on the source with no SMB1 client inventory. See Phase 0.5. |
| Schema | `(Get-ADObject (Get-ADRootDSE).schemaNamingContext -Properties objectVersion).objectVersion` | Below the target's requirement, or a prior adprep left it mid-upgrade. |
| Replication health | `repadmin /replsummary`, `dcdiag /q` | Any failure. Never add a DC to a broken domain. |
| Kerberos encryption | `msDS-SupportedEncryptionTypes` on users and computers | Unset or RC4-only, if the target is 2025. See below. |
| Licensing | Windows Server key for the target version, hypervisor licence | Missing. This is a procurement lead time, not a technical one. |
| Backup | A restorable system state backup less than 24 hours old, verified | Untested. Your entire rollback story depends on this. |
| Free capacity | Datastore or host has room for source and destination running concurrently | No. Concurrent running is the rollback. |

---

## Phase 0.5 — Legacy source: Server 2012 R2

Skip this phase if the source is 2016 or later. If it is 2012 R2, none of it is optional.

### Upgrade path

There is no single-hop route from a 2012 R2 domain to a 2025 domain controller. The
constraint chains: a 2025 DC needs domain and forest level 2016, level 2016 requires every DC
in the domain to be 2016 or later, and the 2012 R2 DC is by definition not. Three viable
routes:

| Route | Description | Verdict |
|---|---|---|
| **Target 2022 instead** | One migration. 2022 shares the 2016 functional level requirement floor of 2008, so it drops straight in. | Almost always the right call. Supported into the next decade. |
| **Two-stage** | 2012 R2 to 2019 or 2022 now, demote the old DC, raise to level 2016, add a 2025 DC later. | Correct if the client specifically needs 2025. Two cutovers, two windows, two invoices. Be honest about that up front. |
| **Big bang** | Build 2019/2022, demote 2012 R2, raise level, promote 2025, demote the interim. | Technically works. Compresses two projects into one window with no rollback margin. Do not. |

If the client is going to end up doing this twice, that is the strongest possible argument
for the DFS namespace strategy in Phase 2. You pay the abstraction cost once and the second
migration is a folder target toggle.

### FRS to DFSR

A 2012 R2 domain may still replicate SYSVOL with FRS. No 2019 or later DC will promote into
one. This is a blocking gate, and the migration itself is a multi-day process because each
state must reach consistency across every DC before the next.

```cmd
:: from the existing DC, as Domain Admin
dfsrmig /getglobalstate
dfsrmig /setglobalstate 1
dfsrmig /getglobalstate
```

State 1 (Prepared) creates `C:\Windows\SYSVOL_DFSR` alongside the existing `SYSVOL`. Wait for
"Migration has reached a consistent state on all domain controllers" before continuing. Do
not proceed on a partial result.

```cmd
dfsrmig /setglobalstate 2
```

State 2 (Redirected) points share access at the DFSR copy. **This is the last state from
which you can roll back** with `dfsrmig /setglobalstate 1`. Sit here for at least 24 hours and
prove it:

- Browse `\\domain.local\sysvol` and confirm the scripts folder and its contents are present.
- Drop a temporary file in `SYSVOL_DFSR` on the DC and confirm it appears via the share.
- Log a user who has never signed in on that workstation in, and confirm policy and scripts apply.

```cmd
dfsrmig /setglobalstate 3
```

State 3 (Eliminated) removes FRS. One-way. Verify consistency once more, then raise the
functional level if the target requires it.

Budget a week for this, not an evening. Run it as its own change with its own window, ahead
of the migration, so a problem here does not consume the migration window.

### SMB1

A 2012 R2 file server frequently has SMB1 enabled. Server 2019 and later do not install it,
and you should not add it back. Before cutover, find out whether anything actually needs it:

```powershell
Set-SmbServerConfiguration -AuditSmb1Access $true -Force
# then, after a representative period - a week, ideally spanning a month-end
Get-WinEvent -LogName 'Microsoft-Windows-SMBServer/Audit' |
    Select-Object TimeCreated, Message -First 200
```

Note this is the one write the pre-flight makes on the source. It enables auditing only and is
reversible with `-AuditSmb1Access $false`.

Usual culprits: older MFPs scanning to folder, label printers, industrial or medical control
systems, NAS devices, and anything running an OS older than Windows 7. Each one is a firmware
update, a replacement, or a documented exception. Finding them after cutover is a bad morning.

### Deduplication

If the source data volume is deduplicated, the on-disk size is not the size you need on the
destination. Robocopy rehydrates as it copies, so the destination needs the full logical
size. The discovery script reports both and raises a reference for it. Either size the
destination volume for the logical total, or enable and configure deduplication on the
destination before seeding.

### Other 2012 R2 specifics

- **TLS 1.2** is not enabled by default for .NET and WinHTTP on 2012 R2. Installers,
  agents, and anything downloading over HTTPS may fail with an unhelpful error. Enable it
  on the source before you need it, not while troubleshooting at 11pm.
- **Entra Connect** current versions require Server 2016 or later. A 2012 R2 box is running
  an old and probably unsupported version, so the move is also a product upgrade. Export
  the settings, but expect the import to need attention.
- **Support status.** Server 2012 R2 left extended support in October 2023. Unless the
  client is paying for ESU, the source is unpatched. That is a reason to move quickly and a
  reason not to leave it powered on for 30 days after cutover with shares still exposed.
- **PowerShell 4.0.** Anything you write for the source runs on 4.0. The discovery script
  handles this with fallbacks and records reduced fidelity in the ledger. Ad hoc scripts you
  write during the engagement will not, unless you check.

---

### The 2025 functional level cliff

There is no 2019 or 2022 functional level. 2019 and 2022 both top out at the 2016 level.
2025 introduces the next one. Practical consequence: a client sitting at 2012 R2 FFL cannot
take a 2025 DC at all, and raising to 2016 requires every 2012 R2 and older DC demoted
first. That is a project inside the project. Find it in Phase 0, not at 9pm on cutover night.

### The 2025 Kerberos coexistence problem

There are field reports of domain-wide authentication failure when a 2025 DC is introduced
alongside 2019 or 2022 DCs, traced to Kerberos encryption type mismatch — accounts still
negotiating RC4 against a DC that will not offer it. **Status: reported, not confirmed by me
against a controlled test.** Treat it as a gate anyway, because the cost of checking is ten
minutes and the cost of hitting it is a full outage:

1. Confirm `Network security: Configure encryption types allowed for Kerberos` in the
   Default Domain Policy includes AES128 and AES256 and is applied.
2. Reset the krbtgt password twice, ten hours apart, well before the migration, if it has
   never been rotated. This forces AES key material to exist.
3. Introduce the 2025 DC outside business hours with the old DC still authenticating, so
   powering the new one off is a viable immediate rollback.

If the client is on 2019 or 2022 and there is no feature they need from 2025, the honest ROI
call is to target 2022. It shares the 2016 functional level, has no coexistence unknowns,
and is supported past most clients' next refresh cycle. Choose 2025 when the client is
already at 2016 FFL, has no other DCs to coexist with, or specifically wants the newer
support horizon.

**Rollback position at end of Phase 0:** nothing has changed. Free.

---

## Phase 1 — Discovery

Pull the toolkit onto the source with Download.bat, then run `Migration\Start-Migration.bat`
and choose **1 Export**. That runs `Scripts\Invoke-ServerDiscovery.ps1` elevated. It writes
nothing outside its own output folder (`Migration\Output\<HOST>-Discovery-<stamp>\` and a zip).
To run it directly:

```powershell
.\Scripts\Invoke-ServerDiscovery.ps1 -IncludeFileScan -SampleMinutes 30 -Sanitize
```

Upload the zip, or the `CLAUDE-BUNDLE\` folder (the `-Sanitized` copy if it leaves the client's
project), to the engagement's Claude project. Then on any machine choose **2 Build** to generate
the engagement folder, and on the new hardware **4 Baseline** for the checklist and ITGlue
export. After cutover, **5 Verify** compares the destination against this discovery.

The script runs on PowerShell 4.0 and up. On a 2012 R2 source it falls back to WMI, ADSI,
and command-line tools for local accounts, time zone, allocation unit size, and printer
security descriptors, and records the reduced fidelity in the ledger rather than failing.
Nothing of migration consequence is lost — printer security descriptors, for instance, are
still inside the `printbrm` export. Do not install WMF 5.1 on the source just to run this.

Add `-IncludeLongPathScan` if the client has deep folder structures, `-IncludeLogonAnalysis`
if audit logon success is enabled and you want to see who actually touches the box.

Read the output in this order:

1. `LEDGER.md` — what failed or was skipped. A skipped collector is a hole in your picture.
2. `REFERENCES.md` — everything in the environment pointing at this server, by severity.
3. `SUMMARY.md` — the human read.
4. `discovery.json` — attach to the project for the AI pass.

Run it a second time about a week later if the client has intermittent workloads. The
connection sampling and SMB session data are point-in-time and a monthly batch job will not
show up in a Tuesday afternoon snapshot.

### What discovery cannot see

Say this out loud to yourself and put it in the client communication. The script runs on the
server, so it finds anything the server knows about. It cannot find:

- Manually mapped drives in user profiles that were never delivered by GPO.
- ODBC DSNs configured on individual workstations.
- Scan-to-folder destinations stored in MFP and scanner firmware.
- Hardcoded UNC paths inside application config files on other servers.
- Backup jobs on other systems targeting this server's shares.
- Anything a vendor configured on a workstation once, three years ago, and did not document.

The mitigation is the identity strategy in Phase 2, not more discovery.

**Rollback position:** nothing has changed. Free.

---

## Phase 2 — Identity strategy decision

This is the single decision that determines how the rest of the project feels. Full detail
and rollback comparison is in `Cutover-and-Rollback.md`. Summary:

| Strategy | Client friction | Rollback | Use when |
|---|---|---|---|
| **A. Identity transfer** — new server takes the old name as an alias plus the old IP | Lowest | Poor after cutover | Single-server clients, heavy manual mapping, short window |
| **B. Clean cut** — new name and IP, everything repointed explicitly | Highest | Good | Small user counts, well-documented environments, or when the old name is genuinely bad |
| **C. Abstraction first** — publish a DFS namespace, repoint clients to it, then migrate behind it | Medium once, near zero thereafter | Excellent | 25+ users, or any client you expect to migrate again |

Strategy C is the one the old guide never considered and it is the highest-ROI change
available. You are already editing GPO drive maps during the migration. Pointing them at
`\\domain.local\shares\Company` instead of `\\DC1\Company` costs the same edit and means the
next migration is a folder-target swap with no client-side change at all.

The honest ROI call: below roughly 15 users and one server, strategy C adds a namespace to
maintain for a benefit that may never be collected — use A. Above that, or if the client has
a history of server refreshes, C pays for itself on the second migration.

**Rollback position:** nothing has changed. Free.

---

## Phase 3 — Build and baseline

Build the destination. Nothing here touches the production environment except a domain join.

- Size from the discovery `Storage` and `System` nodes, not from a guess. Match or exceed
  logical processors and RAM, match drive letters exactly, and size the data volume with
  room for the largest single-day change plus 30 percent.
- Match the source's NTFS allocation unit size on data volumes if the workload is large-file
  heavy. Discovery reports it.
- VMXNET3 on ESXi, synthetic adapter on Hyper-V. Same port group and VLAN as the source.
- Set the destination's DNS to the existing DC. Domain join. Do not promote yet.
- Patch to current before doing anything else. A DC promotion on a half-patched box is a
  bad trade.
- Install the RMM agent, AV, and backup agent, and confirm the first backup job completes
  successfully **before** the server holds any data. Verify the job ran, do not assume the
  ticket closing means it ran.

**Take a checkpoint or snapshot of the destination here.** This is the "clean baseline"
restore point and it costs nothing because the machine holds no unique state yet.

**Rollback position:** delete the VM. Free. The domain has a stale computer object, nothing
more.

---

## Phase 4 — Promote and pre-stage

Everything in this phase is additive. The source continues to serve production throughout.

### 4.1 Promote to DC

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSDomainController -DomainName "domain.local" -InstallDns -Credential (Get-Credential) -SiteName "Default-First-Site-Name"
```

Verify before proceeding:

```powershell
repadmin /replsummary
dcdiag /v /c /e | Select-String -Pattern "failed|error"
Get-ADDomainController -Filter * | Select Name, IsGlobalCatalog, OperationMasterRoles
```

DNS delegation warnings during promotion are expected and are not errors.

**Rollback: good.** `Uninstall-ADDSDomainController` cleanly demotes. If it will not demote
cleanly, `ntdsutil metadata cleanup` from the surviving DC removes it. The domain is
unaffected either way. This is the last phase with genuinely cheap rollback.

### 4.2 Roles and features

Do not blanket-install everything the source had. The old toolkit did, and it dragged
forward roles nobody had used in years. Install selectively from the discovery `Roles` node:

```powershell
$wanted = 'AD-Domain-Services','DNS','DHCP','FS-FileServer','Print-Services','RSAT-AD-Tools'
Install-WindowsFeature -Name $wanted -IncludeManagementTools
```

Anything on the source that is not on your list is a decision you made, and it should appear
in the client communication as "we are not carrying X forward."

### 4.3 Shares

Recreate shares with cmdlets, not by importing `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`.

The registry import was the weak point of the old process. It requires a reboot, it enables
every share the moment it takes effect whether or not the data is in place, and remapping
paths means hand-editing binary-adjacent registry values under time pressure. Generate a
script from discovery instead:

```powershell
# Generated from discovery.json - review paths before running on the destination
New-Item -Path 'D:\Shares\Company' -ItemType Directory -Force
New-SmbShare -Name 'Company' -Path 'D:\Shares\Company' `
    -FolderEnumerationMode AccessBased -CachingMode Manual -FullAccess 'Everyone'
Grant-SmbShareAccess -Name 'Company' -AccountName 'DOMAIN\Finance' -AccessRight Change -Force
# NTFS ACLs travel with the data via robocopy /COPYALL. Do not set them by hand.
```

Share permissions and NTFS permissions are separate. Robocopy carries NTFS. Share-level
permissions come from `Get-SmbShareAccess` in the discovery output and must be recreated
explicitly. Getting this backwards is the most common cause of "I can see the folder but I
cannot open anything" on Monday.

Stage the shares but leave the destination out of DNS and out of any GPO. A share nobody
knows the name of is not a risk.

### 4.4 DHCP

The discovery script already produced `raw\dhcp-export.xml` via `Export-DhcpServer`. Import
on the destination but **do not activate**:

```powershell
Import-DhcpServer -File .\dhcp-export.xml -BackupPath C:\DhcpBackup -Leases -ServerConfigOnly:$false
Add-DhcpServerInDC -DnsName "DC2.domain.local" -IPAddress 10.0.0.11
Get-DhcpServerv4Scope | Set-DhcpServerv4Scope -State InActive
```

Verify scopes, options, reservations, and exclusions match the source before you go near
the activation switch. Update option 6 to the destination's IP now, while the scope is
inactive and cannot hand it out.

### 4.5 Printers

Restore the `printbrm` export the discovery script produced. This works cleanly once the
`print$` share exists on the destination:

```cmd
C:\Windows\System32\spool\tools\printbrm.exe -r -s \\DC2 -f printers.printerExport
```

Verify with `Get-Printer | Where-Object Shared` and by browsing `\\DC2` from a workstation.
Do not publish to AD yet if the source has the same queue names published.

### 4.6 Applications

Handle each hosted application on its own schedule, ahead of the file cutover where possible.
The discovery `KnownApplications` node flags the common ones with their specific gotchas.
The general rule: an application is migrated when a user has completed a real transaction
against it on the new server, not when the installer finished.

Entra Connect deserves specific mention. Install on the destination with the exported
settings, and make sure exactly one sync engine is out of staging mode at any moment. Two
active engines produce conflicting writes to the tenant and the cleanup is unpleasant.

**Rollback position at end of Phase 4:** still good. Nothing in production points at the
destination. Demote, delete, done. The one exception is any application you moved — those
have their own rollback which you should have established before moving them.

---

## Phase 5 — Data seeding

Run the copy from the **destination**, pulling from the source. The destination does the ACL
work, the log lands locally, and a network interruption fails the job rather than leaving the
source in a strange state.

### Modernized robocopy

The old guide's switch set was `/e /zb /copy:DATSOU /MIR /r:3 /w:3 /tee /log /MT:64 /V /NP`.
Problems with it:

- `/z` (restartable mode) carries a substantial per-file overhead and is close to useless on
  a LAN with millions of small files. Keep `/b` (backup mode), drop `/z`.
- `/e` is redundant with `/MIR`. `/MIR` is `/e` plus `/purge`.
- `/copy:DATSOU` is correct, but directory timestamps need `/dcopy:DAT` separately.
- `/V` on a seeding pass produces log files measured in gigabytes because it lists every
  skipped file. Save it for the final pass, or drop it entirely.
- `/MT:64` past about 32 threads stops helping and starts hurting on a single NIC or
  spinning storage.
- No junction exclusion, so a recursive junction can send the job into a loop.

**Seeding pass** — run repeatedly, days ahead, during business hours:

```cmd
robocopy "\\OLDSRV\D$\Shares" "D:\Shares" /B /COPYALL /DCOPY:DAT /E /XJ /R:1 /W:1 /MT:32 /NFL /NDL /NP /LOG:C:\Migration\seed-%DATE:~-4%%DATE:~4,2%%DATE:~7,2%.log
```

No `/MIR` on seeding passes. You do not want a mid-project mistake purging the destination,
and the purge only matters on the final pass.

**Final pass** — after users are off, source made read-only:

```cmd
robocopy "\\OLDSRV\D$\Shares" "D:\Shares" /B /COPYALL /DCOPY:DAT /MIR /XJ /R:3 /W:5 /MT:16 /NP /TEE /LOG:C:\Migration\final.log
```

**Verification pass** — this is the step the old guide was missing. Run the identical command
with `/L` added. It lists what would be copied without copying. A clean result is zero files
and zero directories to copy:

```cmd
robocopy "\\OLDSRV\D$\Shares" "D:\Shares" /B /COPYALL /DCOPY:DAT /MIR /XJ /L /NP /LOG:C:\Migration\verify.log
```

Anything non-zero in the verify log is a file you are about to leave behind. Investigate
before cutover, not after.

Additional switches worth knowing:

- `/J` — unbuffered I/O. Meaningful gains on large files (VHDs, media, database backups),
  no benefit on small files.
- `/COMPRESS` — SMB compression, available only when both ends are Server 2022 or later.
  Useful across a WAN or slow link, counterproductive on a fast LAN.
- `/XD "System Volume Information" "$RECYCLE.BIN"` — keeps junk out of the mirror.
- `/SEC` is not `/COPYALL`. Use `/COPYALL`.

The `/MIR` warning from the old guide stands and should never be softened: source first,
destination second, and a reversed pair deletes production data. Write the command in a
`.cmd` file, read it out loud, then run it.

**Rollback position:** source data is untouched. Free.

---

## Phase 6 — Cutover

See `Cutover-and-Rollback.md` for the sequenced runbook per strategy. High level:

1. Notify. Confirm the window. Never a Friday. Tuesday through Thursday.
2. Reduce DNS TTL on relevant records to 300 seconds at least 24 hours in advance so client
   caches turn over quickly when you make the change.
3. Reduce DHCP lease to 30 minutes at least two lease cycles in advance. The old guide had
   this right and it remains the correct move.
4. Disconnect SMB sessions and close open files on the source, then make the source shares
   read-only rather than removing them. A read-only share is instantly reversible; a deleted
   share is a rebuild.
5. Final robocopy, then the verification pass.
6. Transfer FSMO roles. `Move-ADDirectoryServerOperationMasterRole` handles all five in one
   command and is faster and less error-prone than the five GUI dialogs the old guide used.
7. Execute the identity change for your chosen strategy.
8. Verify from a real workstation with a real user account.

```powershell
Move-ADDirectoryServerOperationMasterRole -Identity "DC2" `
    -OperationMasterRole SchemaMaster,DomainNamingMaster,PDCEmulator,RIDMaster,InfrastructureMaster
netdom query fsmo
```

**Rollback position:** this is where it gets expensive. Detail in the rollback document.

---

## Phase 7 — Stabilize

Plan for a bad morning and staff for it. The client should be told to expect one.

Same-day checks:

- DNS on the destination points only at itself. Remove the source as a secondary.
- DHCP scope option 6 hands out only the destination.
- Every static-DNS device from the discovery `References` list has been updated: other
  servers, access points, MFPs, the firewall's SSLVPN client profile, LDAP bind targets on
  the firewall, DHCP relay targets on switches.
- A real user, on a real workstation, after a reboot: drive maps present, printers present,
  a document opens and saves, the LOB application launches and completes a transaction.
- `dcdiag /v` and `repadmin /replsummary` clean.

Day two through five:

- Watch for the long tail: monthly batch jobs, quarterly reports, the one user who was on
  holiday. This is why the source stays alive.

## Phase 8 — Decommission

Not before day 14, and not before the client has been through at least one month-end if
their workload is month-end heavy.

1. Confirm the source has served nothing for a week. Its own event logs and `Get-SmbSession`
   will tell you.
2. Final system state backup of the source, retained per the client's retention policy.
3. Demote: `Uninstall-ADDSDomainController`.
4. Power off. Leave the VM in place, powered off, for another 30 days before deleting.
5. Update documentation: IT Glue configurations, network diagram, backup job targets,
   monitoring, firewall address objects, and the client's asset list.
6. Reclaim the licence if applicable.

The last step is the one that gets skipped and the one that generates a ticket eight months
later when a backup job is still pointing at a server that no longer exists.
