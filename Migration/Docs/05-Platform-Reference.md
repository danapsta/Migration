**Windows Server Migration — Platform Reference**

*Bench reference for migrations from Server 2012 R2 and later, targeting 2016, 2019, 2022, or 2025. Verify anything marked amber against current vendor documentation before relying on it.*

## Colour convention

| **Colour** | **Meaning** |
| --- | --- |
| Red | Blocker. Stop and resolve before proceeding. |
| Amber | Supported but validate in your environment first, or carries a known caveat. |
| Green | Supported and safe to rely on. |
| Grey | Not applicable or not available in this combination. |

# Functional levels and schema

There is no Server 2019 or Server 2022 functional level. Both top out at the Server 2016 level. Server 2025 introduces the next one, which is why a 2025 DC has a prerequisite that a 2022 DC does not.

## Minimum level to promote a new DC

| **Target DC OS** | **Minimum domain and forest level** | **SYSVOL** | **Notes** |
| --- | --- | --- | --- |
| Server 2012 R2 | Server 2003 | FRS or DFSR | Source only. Last version that will run alongside FRS. |
| Server 2016 | Server 2003 | DFSR required | Rarely the target now. |
| Server 2019 | Server 2008 | DFSR required | FRS is not supported at all. |
| Server 2022 | Server 2008 | DFSR required | Same prerequisites as 2019. Safest current target. |
| Server 2025 | Server 2016 | DFSR required | A 2012 R2 level domain is blocked outright. Raising requires demoting every DC older than 2016 first. |

## Schema versions (objectVersion)

| **Value** | **Introduced by** |
| --- | --- |
| 47 | Server 2008 R2 |
| 56 | Server 2012 |
| 69 | Server 2012 R2 |
| 87 | Server 2016 |
| 88 | Server 2019 and Server 2022 |
| 91 | Server 2025 |

Query: (Get-ADObject (Get-ADRootDSE).schemaNamingContext -Properties objectVersion).objectVersion

## Upgrade paths from a Server 2012 R2 domain

| **Route** | **Hops** | **Verdict** |
| --- | --- | --- |
| 2012 R2 to 2019 or 2022 | One | Drops straight in once FRS is eliminated. Level 2008 is sufficient. Almost always the right call. |
| 2012 R2 to 2022, later to 2025 | Two projects | Correct if the client specifically needs 2025. Two windows, two invoices. Quote it that way. |
| 2012 R2 direct to 2025 | Not possible | A 2025 DC needs level 2016. Level 2016 needs every pre-2016 DC demoted. Blocked by definition. |
| All of it in one window | One | Technically achievable, compresses two projects with no rollback margin. Do not. |

## PowerShell availability on the source

Server 2012 R2 ships PowerShell 4.0. Anything written to run on the source must respect that floor.

| **Feature** | **2012 R2 (PS 4.0)** | **2016+ (PS 5.1)** | **Fallback used** |
| --- | --- | --- | --- |
| Get-LocalUser / Get-LocalGroupMember | No | Yes | WinNT ADSI provider |
| Get-TimeZone | No | Yes | TimeZoneInformation registry key |
| Get-Printer -Full (PermissionSDDL) | No | Yes | Descriptors are inside the printbrm export |
| Get-Service .StartType | No | Yes | Win32_Service StartMode |
| Get-Volume .AllocationUnitSize | No | Yes | fsutil fsinfo ntfsinfo |
| PowerShell classes | No | Yes | Not used |
| Get-CimInstance, SmbShare, NetAdapter, Storage, DhcpServer, DnsServer, PrintManagement, ScheduledTasks, DFSN, DFSR, Get-OdbcDsn | Yes | Yes | None needed |

# Pre-flight gates

| **Gate** | **Command** | **Pass condition** |
| --- | --- | --- |
| SYSVOL engine | dfsrmig /getglobalstate | State 3, 'Eliminated'. Anything else blocks a 2019+ DC. Live risk on a 2012 R2 source. |
| Upgrade path | Source OS versus target OS | Single hop, or a two-stage plan agreed with the client. |
| PowerShell floor | $PSVersionTable.PSVersion | 4.0 on 2012 R2. Source-side scripts must run on it. |
| SMB1 | Get-SmbServerConfiguration │ Select EnableSMB1Protocol | Disabled, or an SMB1 client audit has been run and the dependants identified. |
| Forest level | Get-ADForest │ Select ForestMode | 2016 or higher for a 2025 target. |
| Domain level | Get-ADDomain │ Select DomainMode | 2016 or higher for a 2025 target. |
| Replication | repadmin /replsummary | Zero failures. Never add a DC to a broken domain. |
| DC health | dcdiag /v /c /e | No failed tests. |
| Kerberos encryption | msDS-SupportedEncryptionTypes on users and computers | AES negotiated before introducing a 2025 DC. |
| Backup | Restore test | Verified restorable system state under 24 hours old. |
| Licensing | M365 admin centre or VLSC | Key in hand before the build. |
| Capacity | Datastore free space | Room to run source and destination concurrently. |

# FRS to DFSR migration states

Only relevant when the source domain still replicates SYSVOL with FRS, which in practice means a 2012 R2 or older DC. Run as its own change with its own window, ahead of the migration. Budget a week.

| **State** | **Command** | **Effect** | **Rollback** |
| --- | --- | --- | --- |
| 0 Start | dfsrmig /getglobalstate | FRS only. Starting point. | n/a |
| 1 Prepared | dfsrmig /setglobalstate 1 | Creates SYSVOL_DFSR alongside SYSVOL. FRS still authoritative. | setglobalstate 0 |
| 2 Redirected | dfsrmig /setglobalstate 2 | Share access points at the DFSR copy. Last reversible state. Sit here 24 hours and test. | setglobalstate 1 |
| 3 Eliminated | dfsrmig /setglobalstate 3 | FRS removed. Required before any 2019+ DC promotion. | None. One way. |

Wait for "Migration has reached a consistent state on all domain controllers" between every state. Never proceed on a partial result.

# Tool applicability

| **Tool** | **Use for** | **Applies when** | **Caveat** |
| --- | --- | --- | --- |
| Storage Migration Service | File server inventory, transfer, and identity cutover | Destination 2019, 2022, or 2025. 2012 R2 is a supported source. | Cannot cut over from a domain controller. Inventory and transfer still work. Certificates naming the old server are not reissued automatically. |
| Robocopy | Bulk data seeding and final sync | Always | See switch reference. /MIR reversed deletes production data. |
| printbrm.exe | Printer queues, drivers, ports, processors | Always | Restore needs the print$ share present on the destination. |
| Export-DhcpServer / Import-DhcpServer | Scopes, options, reservations, policies, failover | 2012 R2 and later | Import leaves scopes in whatever state the export had. Deactivate before verifying. |
| netdom computername | Adding a name alias, renaming a DC in place | Domain level 2003 or higher | Renaming a DC in place is documented but validate in a lab before using it on a client. |
| DFS Namespaces | Permanently decoupling clients from server names | Any domain | Only helps file paths. Does nothing for printers, DHCP, or LDAP targets. |
| ADMT | Cross-forest or cross-domain account migration | Domain consolidation only | Not required for a same-domain version upgrade. Do not reach for it out of habit. |

# Robocopy switch reference

| **Switch** | **Effect** | **Verdict** |
| --- | --- | --- |
| /B | Backup mode. Uses the backup privilege to read files regardless of ACL. | Always use. Run as an account holding the backup right. |
| /COPYALL | Data, attributes, timestamps, NTFS ACLs, owner, auditing. | Always use. Equivalent to /COPY:DATSOU. |
| /DCOPY:DAT | Copies directory timestamps as well as file timestamps. | Use. Not implied by /COPYALL. |
| /MIR | Mirror. Implies /E plus /PURGE. | Final pass only. Never on a seeding pass. Reversed source and destination deletes live data. |
| /XJ | Excludes junction points. | Always use. Prevents recursive loops. |
| /L | List only. Copies nothing. | The verification pass. A clean final sync lists zero files. |
| /Z | Restartable mode. | Drop on LAN copies. Per-file overhead is substantial with small files. |
| /MT:n | Multi-threaded copy. | 16 to 32. Past 32 the gains stop and contention starts. |
| /J | Unbuffered I/O. | Use for large-file workloads. No benefit on small files. |
| /COMPRESS | SMB compression during transfer. | Both ends must be Server 2022 or later. Helps across a WAN, hurts on a fast LAN. |
| /V | Verbose. Lists skipped files. | Final pass only. On a seeding pass it produces gigabyte log files. |
| /NFL /NDL /NP | Suppress file list, directory list, and progress. | Use on seeding passes for speed and log size. |

# Cutover strategy comparison

| **Strategy** | **Client friction** | **Rollback after cutover** | **Best fit** |
| --- | --- | --- | --- |
| A. Identity transfer (name alias plus IP takeover) | Lowest | Poor. Roughly one hour and two reboots, and only before user data diverges. | Single-server clients with heavy undocumented manual mapping. |
| B. Clean cut (new name, new IP, explicit repoint) | Highest | Good. Old server never changed, revert GPO and DNS. | Small, well-documented environments, or when the old name is genuinely bad. |
| C. DFS namespace abstraction first | Medium once, near zero thereafter | Excellent. A folder target toggle. | 25 or more users, or any client expected to migrate again. |
| D. Alias only, new IP | Low for name-based access, high for anything using the IP | Good. Remove the alias, put the A record back. | Cloud VMs (AWS / Azure) where the old private IP cannot move to the new instance. |

# Common post-cutover failures

| **Symptom** | **Usual cause** | **Fix** |
| --- | --- | --- |
| Drive maps missing after reboot | GPO preference still points at the old path and the alias is not resolving, or the map was manual and never in GPO at all. | Check the alias with netdom computername /enum and confirm a static A record exists. Manual maps need re-creating per user. |
| Printers show as unavailable | Client holds the old UNC path and the alias is not answering, or the driver did not restore. | Verify the alias, then remap via a GPO printer preference with Replace action rather than Update. |
| Users see shares but cannot open anything | Share-level permissions were not recreated. Robocopy carries NTFS, not share ACLs. | Recreate with Grant-SmbShareAccess from the discovery output. |
| Some workstations have no internet | Static DNS on the workstation still points at the old server IP. | From the discovery references list. Fix and set them to DHCP so it does not recur. |
| Authentication fails domain-wide after adding a 2025 DC | Kerberos encryption type mismatch. Accounts still negotiating RC4. | Power off the new DC to restore service, enforce AES in the Default Domain Policy, replicate, then reintroduce. |
| LOB application cannot reach its data | Application config holds a hardcoded path or IP that discovery could not see from the server side. | Vendor support. This is why applications move before the file cutover where possible. |
| SSLVPN clients cannot resolve internal names | The firewall SSLVPN client profile still hands out the old DNS server. | Update the client profile. Note it disconnects active sessions. |
| Certificate warnings on internal services | Certificates issued before cutover still name the old server in subject or SAN. | Reissue. Storage Migration Service does not do this either. |
| MFP scan to folder stops working | Device only speaks SMB1 and the new server does not have it installed. | Firmware update, device replacement, or a documented exception. Do not reinstall SMB1 as a default answer. |
| Destination volume fills during seeding | Source volume was deduplicated. Robocopy rehydrates as it copies. | Size for the full logical total, or enable deduplication on the destination before seeding. |
| Agent or installer fails to download on the source | TLS 1.2 not enabled by default for .NET and WinHTTP on 2012 R2. | Enable TLS 1.2 on the source ahead of the work, not during it. |

*Generated as project reference material. Contains no client-identifying information.*