# Migration toolkit v2

Windows Server migration toolkit: discovery on the old server, generated import scripts for the
new one, and a baseline plus ITGlue documentation for the new hardware.
Runs on **Server 2012 R2, 2016, 2019, 2022 and 2025** (PowerShell 4.0 or later).

## Get it onto a server

Run `Download.bat` from github.com/danapsta/download and choose the Migration script. The
`Migration` folder lands on the Desktop. Double-click **`Start-Migration.bat`** (it asks for
elevation) and pick from the menu:

| # | Where | What | Script |
|---|---|---|---|
| 1 | Old (source) server | **Export**: read-only discovery. Folder + zip in `Output\`, with `CLAUDE-BUNDLE\` for a Claude project | `Scripts\Invoke-ServerDiscovery.ps1` |
| 2 | Anywhere | **Build**: engagement folder of draft import scripts, runbook, checklist and `import-plan.json` | `Scripts\New-MigrationArtifacts.ps1` |
| 3 | New server | **Import**: run one plan step at a time (asks first, logs everything; destructive steps open for review) | menu |
| 4 | New hardware / each VM | **Baseline**: "good looks like" checklist + ITGlue Configuration export | `Scripts\Invoke-ServerBaseline.ps1` |
| 5 | New server, after cutover | **Verify**: baseline + comparison against the source discovery | `Invoke-ServerBaseline.ps1 -CompareTo` |
| 6 / 7 | Old server | AD CS / NPS discovery (offered automatically when found) | `Scripts\Invoke-CADiscovery.ps1`, `Invoke-NpsDiscovery.ps1` |

`Export.bat` and `Import.bat` open options 1 and 3 directly, like the old toolkit.

## Typical engagement

1. **Export** on the old server. Read `LEDGER.md` first (Failed / Skipped = gap in the data),
   then `SUMMARY.md` and `REFERENCES.md`. Upload the zip or `CLAUDE-BUNDLE\` to the client's
   Claude project (`Docs\CLAUDE-PROJECT-INSTRUCTIONS.md` is the project template).
2. **Build** with a strategy: A identity transfer, B clean cut, C DFS namespace, D alias only with a
   new IP (cloud). Edit `00-Share-Map.csv` and rebuild with `-ShareMap` if paths change.
   Every generated script is a draft: read it before running it.
3. **Baseline** the new hardware and each VM; work the Warn / Manual rows; enter the ITGlue
   export through the browser (never the API).
4. **Import** on the new server, step by step, following `Cutover-Runbook.md`.
5. **Verify** after cutover and file the baseline as the new server's record.

## Command line

```powershell
.\Scripts\Invoke-ServerDiscovery.ps1 -SampleMinutes 30 -Sanitize
.\Scripts\New-MigrationArtifacts.ps1 -DiscoveryPath .\Output\FS01-Discovery-20261201-101500.zip `
    -NewServerName FS02 -NewServerIP 10.0.0.21 -Strategy A -OldServerRetiredIP 10.0.0.30
.\Scripts\Invoke-ServerBaseline.ps1 -Location 'Server room' -AgentPatterns 'MyRMM'
.\Scripts\Invoke-ServerBaseline.ps1 -CompareTo .\Output\FS01-Discovery-20261201-101500.zip
```

Use `Get-Help .\Scripts\<script>.ps1 -Full` for every parameter.

## Docs

`Docs\01-Migration-Playbook.md`, `02-Cutover-and-Rollback.md`, `03-Legacy-Script-Audit.md`
(what v1 did and how v2 resolved it), `04-Client-Intake.md`, `05-Platform-Reference.md`,
`06-ITGlue-Field-Map.md`, `CLAUDE-PROJECT-INSTRUCTIONS.md`, `CHANGELOG.md`.

## Rules the toolkit keeps

- Discovery and baseline are read-only: they write only into their own output folder.
- No ping sweeps, no passwords collected, NPS shared secrets redacted.
- Generated destructive scripts default to WhatIf / `$Commit = $false` or are commented out
  block by block, and each one ends with a verification command.
- `Tests\Invoke-KitTests.ps1` (parse, PowerShell 4.0 compatibility, encodings, fixture build of
  all four strategies) runs before every release.
