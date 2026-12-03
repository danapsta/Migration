# Migration Intake

Fill this in per engagement. It seeds the client-specific project alongside that client's
`discovery.json`. Anything marked **Gate** blocks scheduling until answered.

## Engagement

| Field | Value |
|---|---|
| Engagement reference | |
| Source server name / OS / build | |
| Target OS version | |
| Target platform (ESXi / Hyper-V / Azure / physical) | |
| Existing DC count in the domain | |
| User count | |
| Site count | |
| Discovery run date | |
| Discovery collectors failed or skipped | |

## Gates

| Gate | Result | Blocking |
|---|---|---|
| SYSVOL replication engine (`dfsrmig /getglobalstate`) | | |
| FRS to DFSR migration complete and consistent (2012 R2 sources) | | |
| Upgrade path confirmed single-hop, or two-stage plan agreed | | |
| Source PowerShell version | | |
| SMB1 enabled on source, and SMB1 client audit run | | |
| Forest functional level | | |
| Domain functional level | | |
| Schema version | | |
| `repadmin /replsummary` clean | | |
| `dcdiag /q` clean | | |
| Kerberos AES negotiated domain-wide (2025 targets only) | | |
| Target OS licence in hand | | |
| Hypervisor licence and capacity confirmed | | |
| Verified restorable system state backup | | |

## Decisions

| Decision | Choice | Reasoning |
|---|---|---|
| Target version and why (2022 single-hop vs 2025 two-stage) | | |
| Identity strategy (A transfer / B clean cut / C DFS abstraction / D alias only, new IP) | | |
| Old server name after cutover | | |
| Old server IP after cutover | | |
| New server name | | |
| New server primary IP | | |
| Secondary IP taken over (if strategy A) | | |
| Roles carried forward | | |
| Roles deliberately dropped | | |
| Share consolidation target path | | |
| DFS namespace path (if strategy C) | | |

## Applications

One row per hosted application. "Migrated" means a user completed a real transaction on the
new server, not that the installer finished.

| Application | Version | Vendor support engaged | Move before / during / after | Owner | Rollback | Status |
|---|---|---|---|---|---|---|
| | | | | | | |

## Known unknowns

Things discovery cannot see from the server side. Ask the client directly and record the
answers, because these are the Monday morning tickets.

- [ ] Manually mapped drives not delivered by GPO — which users, which paths
- [ ] Workstation ODBC data sources
- [ ] MFP and scanner scan-to-folder destinations
- [ ] Application config files on other servers containing UNC paths
- [ ] Backup jobs on other systems targeting this server
- [ ] Anything with a monthly, quarterly, or annual run cycle that a discovery snapshot missed
- [ ] Remote or hybrid users and how they reach these resources
- [ ] Any device with a static DNS entry pointing at the source
- [ ] SMB1-dependent devices: MFPs, label printers, NAS, control systems, pre-Windows 7 hosts
- [ ] Source data volume deduplicated, and destination sized for the full logical total

## Client agreements

| Item | Agreed | Date |
|---|---|---|
| Cutover window (not a Friday) | | |
| After-hours charges acknowledged | | |
| Expectation set: a painful morning is likely | | |
| Data divergence point explained and accepted | | |
| Named client contact available during the window | | |
| Named client contact available the following morning | | |

## Rollback readiness

Copied from `Cutover-and-Rollback.md`. All must be checked before the window opens.

- [ ] Verified restorable system state backup, less than 24 hours old
- [ ] GPOs backed up with `Backup-GPO`, restore path recorded
- [ ] Home directory and profile manifest exported, restore script written
- [ ] Reverse robocopy script written, path-checked, staged on the source
- [ ] Replacement IP for the old server confirmed free
- [ ] Abort criteria written down with a named decision time
- [ ] Out-of-band console access to both servers that does not depend on the identity being moved

## Post-migration close-out

- [ ] IT Glue configurations updated for both servers
- [ ] Backup job targets updated and a successful job verified
- [ ] Monitoring updated, old server alerts suppressed or removed
- [ ] Firewall address objects and LDAP bind targets updated
- [ ] Network diagram updated
- [ ] Old server demoted (not before day 14)
- [ ] Old server powered off, VM retained 30 days
- [ ] Licence reclaimed if applicable
- [ ] Discovery rerun against the new server and filed as the new baseline
