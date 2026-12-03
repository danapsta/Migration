# Cutover Strategies and Rollback Design

The old process burns the bridge early: demote the old DC, rename it, re-IP it, then hand its
identity to the new server. By the time the new server answers to the old name, the old
server is no longer a domain controller and getting it back means a re-promotion.

That ordering is not required. Most of it can be reordered so the irreversible steps happen
last and there are fewer of them.

---

## The reversibility budget

Rank every cutover action by what it costs to undo. Sequence so the cheap ones happen first
and the expensive ones happen last, after you have evidence the cheap ones worked.

| Tier | Action | Undo cost |
|---|---|---|
| 1 | DNS record edit, DHCP scope option, GPO edit, share read-only toggle, DFS folder target | Seconds. Reverse the edit. |
| 2 | IP address change, computer name alias add or remove, FSMO transfer | Minutes. Reverse the command. |
| 3 | Computer rename (either server) | One reboot each way. |
| 4 | Bulk AD attribute update (home directories, profile paths) | Minutes **if** you exported the manifest first. Hours of manual work if you did not. |
| 5 | DC demotion | Hours. Re-promotion plus replication convergence. |
| 6 | User data written to the new server after cutover | Not reversible without losing work. This is the real point of no return. |

Tier 6 is the one that matters. Everything technical above it can be undone. Once a user
saves a file on the new server, rolling back to the old data set loses that file. So the
practical question is never "can I roll back" but "can I roll back **before the data
diverges**", and the answer is yes if you sequence correctly and keep a tested reverse copy
script ready.

---

## Strategy A — Identity transfer (new server takes the old name and IP)

Lowest client friction. This is the right default for single-server clients with a lot of
undocumented manual mapping.

### Improved sequence

The change from the old guide is in steps 4 and 5. **Do not demote the old DC to rename it.**
A domain controller can be renamed in place with `netdom computername`, which means the old
server stays a functioning DC through the entire cutover and remains an immediate fallback.

1. **Prepare (T-24h).** DNS TTLs to 300s. DHCP lease already at 30 minutes. Backup every GPO
   you intend to touch:
   ```powershell
   Backup-GPO -All -Path C:\Migration\GPO-Backup -Comment "Pre-migration $(Get-Date -f yyyy-MM-dd)"
   ```
2. **Export the home directory manifest** before touching anything:
   ```powershell
   Get-ADUser -Filter * -Properties homeDirectory,homeDrive,profilePath,scriptPath |
     Where-Object { $_.homeDirectory -or $_.profilePath -or $_.scriptPath } |
     Select-Object SamAccountName,homeDirectory,homeDrive,profilePath,scriptPath |
     Export-Csv C:\Migration\home-manifest.csv -NoTypeInformation
   ```
   Write the restore script at the same time and keep it beside the manifest. A rollback plan
   you have to compose under pressure is not a rollback plan.
3. **Quiesce the source.** Close SMB sessions and open files, then set every share to
   read-only rather than removing it:
   ```powershell
   Get-SmbSession | Close-SmbSession -Force
   Get-SmbOpenFile | Close-SmbOpenFile -Force
   Get-SmbShare | Where-Object { $_.Name -notmatch '\$$' } | ForEach-Object {
       Revoke-SmbShareAccess -Name $_.Name -AccountName 'Everyone' -Force
       Grant-SmbShareAccess  -Name $_.Name -AccountName 'Everyone' -AccessRight Read -Force
   }
   ```
   Read-only is reversible with one command. Unsharing is a rebuild from the share list.
4. **Final robocopy, then the `/L` verification pass.** Zero to copy, or stop and investigate.
5. **Transfer FSMO to the new server.** Reversible with the same command in the other
   direction, as long as both DCs are healthy.
   ```powershell
   Move-ADDirectoryServerOperationMasterRole -Identity DC2 `
     -OperationMasterRole SchemaMaster,DomainNamingMaster,PDCEmulator,RIDMaster,InfrastructureMaster
   netdom query fsmo
   ```
6. **Rename the old DC in place, without demoting it.**
   ```cmd
   netdom computername OLDSRV /add:OLDSRV-RET.domain.local
   netdom computername OLDSRV /makeprimary:OLDSRV-RET.domain.local
   shutdown /r /t 0
   :: after reboot, from the renamed server
   netdom computername OLDSRV-RET /remove:OLDSRV.domain.local
   ```
   **Confidence: this is documented and supported, but I have not personally validated it on
   2012 R2 through 2025 in a lab. Test it on a throwaway DC before using it on a client.**
   The fallback if it misbehaves is the old sequence — demote, rename, and accept the worse
   rollback position. On a 2012 R2 source specifically, confirm the domain is not still on
   FRS first; renaming a DC mid-FRS-migration is asking for trouble.
7. **Change the old server's IP** to a known-free address. Confirm it still replicates:
   `repadmin /replsummary`. It is still a DC and still authenticating.
8. **Give the new server the old identity.** Add the old IP as a secondary address on the
   new server's adapter, then add the old name as an alias:
   ```cmd
   netdom computername DC2 /add:OLDSRV.domain.local
   netdom computername DC2 /enum
   setspn -L DC2
   ```
   Create a static A record for the old name pointing at the new server's primary IP. The
   alias is supposed to register itself; it frequently does not appear in the DNS console,
   so create it explicitly.
9. **Update GPOs, home directories, and static references** from the discovery
   `REFERENCES.md` list.
10. **Test from a real workstation with a real user account after a reboot.** An admin
    session with cached credentials proves nothing.

### Rollback from Strategy A

| Rolling back at | Procedure | Cost |
|---|---|---|
| After step 5 (FSMO moved) | Move roles back. Old DC never stopped being authoritative. | Minutes |
| After step 8 (identity moved) | Remove alias and secondary IP from the new server, restore the old server's name and IP, restore GPOs from backup, restore home directories from the manifest. | Roughly one hour, two reboots |
| After users have written data | Reverse robocopy from the new server back to the old, then the above. | One hour plus copy time. Pre-stage and test this script during Phase 5. |

Pre-staged reverse script, kept on the desktop of the old server, never run casually:

```cmd
:: REVERSE - copies NEW back to OLD. Only during an aborted cutover.
robocopy "\\DC2\D$\Shares" "D:\Shares" /B /COPYALL /DCOPY:DAT /E /XJ /R:1 /W:1 /MT:16 /NP /TEE /LOG:C:\Migration\reverse.log
```

Note the absence of `/MIR`. On a reverse you want additive, not destructive.

### Abort criteria

Decide these before the window opens, not during it. Suggested defaults:

- Cutover not complete and verified within the agreed window plus 90 minutes → roll back.
- AD replication failing between the two DCs after 30 minutes of troubleshooting → roll back.
- More than one core service (auth, shares, print, DHCP) broken simultaneously → roll back.
- One service broken, everything else working → fix forward. Rolling back for one printer
  queue costs more than fixing it.

---

## Strategy B — Clean cut

New name, new IP, every reference updated explicitly. Nothing inherits.

Higher friction on the night and a worse first morning, because anything you missed in
discovery breaks visibly instead of being papered over by an alias. That visibility is also
the advantage: you find the undocumented references immediately rather than discovering them
eighteen months later when someone finally removes the alias.

Rollback is straightforward at every step because the old server never changes name or IP and
never gets demoted. You revert GPOs and DNS and the old server resumes service. The tradeoff
is that "rollback" here means every workstation reverting on its next policy refresh, which
is not instant.

Use when the environment is well documented, the user count is small, the old server name is
genuinely bad (`SERVER2008`, `SBS01`), or the client can absorb a rough day in exchange for a
clean end state.

---

## Migrating twice

If the source is 2012 R2 and the client wants to land on 2025, they are migrating twice: once
to an interim 2019 or 2022 DC now, and again to 2025 after the functional level is raised.

That changes the strategy calculus completely. Strategy A pays its identity-transfer cost
twice and leaves you with a poor rollback position on both nights. Strategy C pays the
abstraction cost once, on the first migration, and the second one becomes a folder target
toggle with a seconds-long rollback.

If the answer to "will this client migrate again within five years" is yes, and for a 2012 R2
to 2025 path it is yes by definition, propose strategy C on the first migration. It is the
one case where the payback is certain rather than probable.

The alternative worth quoting alongside it: target 2022 and migrate once. Cheaper, simpler,
supported into the next decade, and the client keeps the money. Give them both numbers.

---

## Strategy D — Alias only, new IP (cloud hosts)

For a source on AWS, Azure or any platform where the private IP belongs to the old instance's
network interface and cannot be moved to the new one. The new server keeps its own address
and takes the old **name** as an alias; DNS for the old name is repointed to the new address.

1. T-24h: lower the TTL on every record pointing at the old server (`16-DNS-TTL.ps1 -Commit`).
2. Rename the old server (or power it off) so the name is free.
3. Replace the old name's A record with a static record for the new IP.
4. `netdom computername <new> /add:<old>.<domain>` on the new server (SPNs and registration).
5. Verify from a workstation, real user, after `ipconfig /flushdns`.

Name-based access (drive maps, UNC paths, printers by name) follows the alias. Anything that
used the old **IP** does not: hard-coded IPs in scripts and ODBC DSNs, DHCP options 6/43/66/150,
security-group / NSG and firewall rules, VPN profiles, RADIUS clients, scan-to-folder on MFPs.
The generated `Remediation-Checklist.md` lists those for strategy D. Rollback is to remove the
alias and restore the A record (`14-Rollback-Identity.cmd`).

---

## Strategy C — Abstraction first

Two-stage. Stage one is a project on its own, done weeks ahead with no cutover pressure.

**Stage one, well before migration night:**

1. Create a domain-based DFS namespace, `\\domain.local\shares`.
2. Add a folder for each share, with the current file server as the only target.
3. Update GPO drive maps to point at the namespace path instead of the server path.
4. Let it run for two weeks. Every drive map, script, and application config that gets
   repointed to the namespace is now permanently insulated from server identity.

**Stage two, on migration night:**

1. Add the new server as a second folder target, disabled.
2. Final data sync.
3. Disable the old target, enable the new one.
4. Done. No client-side change, no alias, no IP takeover.

Rollback is a folder target toggle. Seconds. This is by a wide margin the best rollback
posture available and it is the only strategy where the third migration is easier than the
second.

The costs, stated honestly: a namespace is another thing to document and another failure
mode for a technician who has not seen DFS before. It does not help with printers, DHCP,
LDAP bind targets, or anything else that is not a file path. And it requires the client to
absorb a stage-one change that delivers no visible benefit at the time. On a ten-user
single-server client that is a hard sell and probably not worth it. Above about twenty-five
users, or for any client on a refresh cycle, it is the right call and you should be
proposing it as part of the migration quote rather than as a separate project.

---

## Snapshots as rollback

Useful, with limits worth being precise about.

Both ESXi and Hyper-V expose VM-GenerationID, and domain controllers from 2012 onward use it
to detect that they have been reverted. On detection the DC discards its RID pool and resets
its invocation ID, which prevents the USN rollback scenario that made DC snapshots genuinely
dangerous in the 2003 and 2008 era. Reverting a DC snapshot is therefore no longer
catastrophic.

It is still not a rollback plan:

- Reverting the **new** DC to its Phase 3 baseline is clean and is a legitimate move if the
  promotion goes badly. Everything it learned came from replication and it will relearn it.
- Reverting the **old** DC after cutover loses every AD change made in between across the
  whole domain, because that DC was authoritative for some of them. Do not.
- A snapshot left in place through a large robocopy will grow enormous and can fill the
  datastore. Take the baseline snapshot, then delete it before Phase 5, and rely on backups
  from that point.
- A snapshot is not a backup and does not survive the datastore.

Practical rule: snapshot the destination before promotion and before any high-risk
application install. Rely on system state backup and the surviving DC for everything else.

---

## Rollback readiness checklist

Confirm all of these before the cutover window opens. If any is unchecked, the window does
not open.

- [ ] Verified restorable system state backup of the source, less than 24 hours old.
- [ ] All touched GPOs backed up with `Backup-GPO`, restore path recorded.
- [ ] Home directory and profile path manifest exported to CSV, restore script written.
- [ ] Reverse robocopy script written, path-checked, and present on the source.
- [ ] Old server's replacement IP identified and confirmed free.
- [ ] Abort criteria agreed and written down, with a named decision time.
- [ ] Client informed that rollback after users begin writing to the new server means losing
      that work, and has agreed to the window in which that becomes true.
- [ ] Both servers have console access that does not depend on the identity being moved.
      Do not put yourself in a position where the RDP session you are working in is the thing
      you just re-IP'd.
