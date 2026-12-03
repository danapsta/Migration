# Changelog

## 2.0.0

One toolkit replaces the 2023 batch scripts and the separate Claude-built scripts
(discovery v1.6, artifacts v1.1, CA / NPS discovery v1.3, Get-ShareBaseline, Get-Baseline).

**Compatibility:** every script, including generated ones, runs on Server 2012 R2, 2016, 2019,
2022 and 2025 (PowerShell 4.0 floor). Checked by `Tests\Invoke-KitTests.ps1`.

### Launcher
- `Start-Migration.bat` elevates through `%~dp0` and opens a menu (`Migration.ps1`): Export,
  Build, Import step, Baseline, Verify, AD CS, NPS. Replaces the self-modifying v1 wrapper.
- `Export.bat` / `Import.bat` kept as shims for the v1 double-click habit.
- Output goes to `Migration\Output\`.

### Shared library (`Lib\MigrationKit.psm1`)
- Collector / ledger / reference engine; one version constant.
- Each section saved as it finishes (`sections\NN-Key.json`), re-read to verify, CliXml fallback.
  Fixes the PowerShell 4.0 `ConvertTo-Json` data loss and the 2 MB `ConvertFrom-Json` limit.
- CIM-with-WMI, ADSI and registry fallbacks for 5.x-only cmdlets; .NET zip; runspace pool.
- Hardware facts shared by discovery and baseline (serial, BIOS, CPU / cores, DIMMs, disks,
  NICs, BMC via IPMI, licensing, hotfixes, agents, VSS writers).
- Claude bundle and sanitized (tokenised) copy of any output folder.

### Export (Invoke-ServerDiscovery)
- All v1.6 collectors, plus: hardware, IP inventory (DHCP / DNS / ARP, no ping sweep), NTFS ACL
  depth, certificate SANs, GPO scripts under SYSVOL\Policies, shadow-copy schedules, DFSR backlog,
  configurable Kerberos cap, native share registry export, `netsh` DHCP fallback, exact roles list.
- CSV sidecars for every table; parallel share sizing; robocopy long-path scan.
- `-Sanitize`, `-RunCompanions`, zip of the run.

### Build (New-MigrationArtifacts)
- Strategy **D** (alias only, new IP) for cloud hosts. Strategy A uses the discovered prefix and
  adapter instead of /24 and "Ethernet".
- `-ShareMap` reads an edited `00-Share-Map.csv` back (DestPath, Include).
- Registry share fallback (`02b`) with paths remapped and role shares removed.
- New: GPO map change list (15), DNS TTL lower / restore (16), SMB1 audit (17), FSMO transfer (18),
  DHCP option 6 as a list, msTS attributes in the home manifest restore, free-IP suggestions.
- `import-plan.json` drives menu 3 (one confirmed step at a time, logged).
- Generated `.cmd` files are ASCII without a BOM (v1.1 wrote a BOM); `.ps1` UTF-8 with BOM.
- Accepts the discovery folder, its zip, or `discovery.json`.

### Baseline (Invoke-ServerBaseline, new)
- New hardware / VM baseline with a scored "good looks like" checklist.
- ITGlue Configuration export (JSON + Markdown) with synced-field flags, interfaces, notes,
  related items and password placeholders. Entered through the browser, never the API.
- `-CompareTo` verifies shares, permissions, roles, printers, DHCP, tasks and applications
  against the source discovery.

### Companions
- `Invoke-CADiscovery.ps1` / `Invoke-NpsDiscovery.ps1` 2.0.0: standalone (no library dependency),
  default output in the toolkit's Output folder, launched from the menu or by discovery.

## 1.x (2023)
Batch wrappers: `Download-Export.bat`, `Upload-Import.bat`, `Information_Export\`, `bin\`.
See `03-Legacy-Script-Audit.md` for what each part did and how v2 replaced it.
