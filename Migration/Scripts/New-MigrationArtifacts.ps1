#Requires -Version 4.0
<#
.SYNOPSIS
    Step 3 of the Migration toolkit ("Build"). Turns a discovery export into a reviewed set of
    per-engagement migration artifacts: import scripts, robocopy jobs, identity cutover and
    rollback, runbook, remediation checklist, tracker CSVs and an import plan the menu can run.

.DESCRIPTION
    Run on your workstation, the destination, or anywhere with PowerShell 4.0+. It reads the
    discovery output and writes an engagement folder. It executes nothing against any server.

    EVERY GENERATED SCRIPT IS A DRAFT. Read it, correct the paths, then run it. The generator
    knows what the source looked like; it does not know what you decided. Generated scripts
    are PowerShell 4.0 safe, so they run on 2012 R2 through 2025.

.PARAMETER DiscoveryPath
    discovery.json, the <HOST>-Discovery-<stamp> folder, or its .zip.
.PARAMETER NewServerName
    NetBIOS name of the destination server.
.PARAMETER NewServerIP
    Primary IPv4 address of the destination server.
.PARAMETER NewServerDnsServers
    DNS servers to hand out in DHCP option 6 after cutover. Defaults to NewServerIP.
.PARAMETER NewAdapterName
    Interface alias on the destination for the secondary-IP step (strategy A). Default 'Ethernet'.
.PARAMETER OldServerRetiredName
    Name the source is renamed to. Defaults to <source>-RET.
.PARAMETER OldServerRetiredIP
    Address the source moves to (strategy A). Discovery's free-IP candidates are suggested.
.PARAMETER ConsolidationRoot
    Destination root for shares. Default D:\Shares.
.PARAMETER Strategy
    A = identity transfer (rename old, new takes old name as alias AND old IP as secondary).
    B = clean cut (no alias, repoint everything).
    C = DFS namespace target swap.
    D = alias only, new IP (cloud / AWS / Azure where the primary IP cannot move).
.PARAMETER DfsNamespace
    Namespace root for strategy C, e.g. \\domain.local\shares.
.PARAMETER ShareMap
    An edited 00-Share-Map.csv from an earlier run. Its DestPath / Include columns win over
    the defaults, so "edit the map, regenerate" works.
.PARAMETER ExcludeShares
    Role-managed shares never copied or recreated (print$, CertEnroll, NETLOGON...).
.PARAMETER OutputPath
    Where to write the engagement folder. Defaults to the toolkit's Output folder.

.EXAMPLE
    .\New-MigrationArtifacts.ps1 -DiscoveryPath ..\Output\FS01-Discovery-20261201-101500.zip `
        -NewServerName FS02 -NewServerIP 10.0.0.21 -Strategy D
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][Alias('DiscoveryJson')][string]$DiscoveryPath,
    [Parameter(Mandatory=$true)][string]$NewServerName,
    [Parameter(Mandatory=$true)][string]$NewServerIP,
    [string[]]$NewServerDnsServers,
    [string]$NewAdapterName = 'Ethernet',
    [string]$OldServerRetiredName,
    [string]$OldServerRetiredIP,
    [string]$ConsolidationRoot = 'D:\Shares',
    [ValidateSet('A','B','C','D')][string]$Strategy = 'A',
    [string]$DfsNamespace,
    [string]$ShareMap,
    [string[]]$ExcludeShares = @('print$','prnproc$','CertEnroll','NETLOGON','SYSVOL','REMINST','WsusContent','UpdateServicesPackages','WSUSTemp','ClusterStorage$'),
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$kitRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $kitRoot 'Lib\MigrationKit.psm1') -Force -DisableNameChecking
if (-not $OutputPath) { $OutputPath = Join-Path $kitRoot 'Output' }
if (-not $NewServerDnsServers) { $NewServerDnsServers = @($NewServerIP) }

#region -------------------------------------------------------------- Load and validate

function Resolve-DiscoveryFolder {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Discovery path not found: $Path" }
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer) { return $item.FullName }
    if ($item.Extension -eq '.zip') {
        $dest = Join-Path $OutputPath ('_extracted\' + $item.BaseName)
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
        Expand-KitZip -ZipPath $item.FullName -Destination $dest
        $inner = Get-ChildItem -LiteralPath $dest -Directory | Select-Object -First 1
        if ($inner -and (Test-Path (Join-Path $inner.FullName 'discovery.json'))) { return $inner.FullName }
        return $dest
    }
    return $item.DirectoryName
}

$srcDir = Resolve-DiscoveryFolder -Path $DiscoveryPath
$jsonPath = Join-Path $srcDir 'discovery.json'
if ((Get-Item -LiteralPath $DiscoveryPath).Extension -eq '.json') { $jsonPath = (Resolve-Path -LiteralPath $DiscoveryPath).Path }

Write-Host "Reading discovery from $srcDir" -ForegroundColor Cyan
$d = $null
if (Test-Path -LiteralPath $jsonPath) {
    $d = Read-KitJson -Path $jsonPath
} else {
    # Combined file missing or damaged: assemble from sections\NN-Key.json
    $h = [ordered]@{}
    foreach ($f in (Get-ChildItem -LiteralPath (Join-Path $srcDir 'sections') -Filter '*.json' | Sort-Object Name)) {
        $h[($f.BaseName -replace '^\d+-','')] = Read-KitJson -Path $f.FullName
    }
    $d = New-Object PSObject -Property $h
}
if (-not $d.Identity) { throw 'Discovery data has no Identity section. Is this a Migration toolkit discovery export?' }

$oldName = $d.Identity.NetBIOS
$oldFqdn = $d.Identity.FQDN
$oldIPs  = @($d.Identity.IPv4)
$domain  = $d.Identity.Domain
if (-not $domain) { $domain = '<DOMAIN>' }
$isDC    = [bool]$d.System.IsDomainController
$legacy  = [bool]$d.System.LegacySource
$kitVer  = Get-KitVersion
$srcKit  = $d.Meta.KitVersion
if (-not $srcKit) { $srcKit = "pre-2.0 ($($d.Meta.ScriptVersion))" }

# Old server's primary adapter and prefix, used instead of hard-coded /24 and "Ethernet"
$oldPrefix = 24
$oldAdapter = $null
foreach ($c in @($d.Network.IPConfiguration)) {
    if ($c.IPAddress -and $oldIPs.Count -gt 0 -and ($c.IPAddress -split ',\s*') -contains $oldIPs[0]) {
        $oldAdapter = $c.Adapter
        $pl = @($c.PrefixLength -split ',\s*')[0]
        if ($pl -match '^\d+$') { $oldPrefix = [int]$pl }
    }
}

if (-not $OldServerRetiredName) { $OldServerRetiredName = "$oldName-RET" }
$freeHint = ''
if (-not $OldServerRetiredIP) {
    $OldServerRetiredIP = '<CONFIRM A FREE ADDRESS>'
    $cand = @($d.IpInventory.FreeRanges | Select-Object -First 3)
    if ($cand.Count -gt 0) { $freeHint = 'Free-IP candidates from discovery (verify in IT Glue first): ' + (($cand | ForEach-Object { "$($_.Start)-$($_.End)" }) -join ', ') }
}
if ($Strategy -eq 'C' -and -not $DfsNamespace) { throw "Strategy C requires -DfsNamespace, e.g. \\$domain\shares" }

$ledger  = @($d.CollectionLedger)
$failed  = @($ledger | Where-Object { $_.Status -in 'Failed','Partial' })
$skipped = @($ledger | Where-Object { $_.Status -eq 'Skipped' })

Write-Host ''
Write-Host ('Source     : {0} ({1})' -f $oldFqdn, ($oldIPs -join ', '))
Write-Host ('OS         : {0}' -f $d.System.OSName)
Write-Host ('Discovery  : toolkit {0}' -f $srcKit)
Write-Host ('DC         : {0}' -f $isDC)
Write-Host ('Destination: {0} ({1})' -f $NewServerName, $NewServerIP)
Write-Host ('Strategy   : {0}' -f $Strategy)
if ($legacy) {
    Write-Host ''
    Write-Host 'Source is Server 2012 R2 or older. Confirm SYSVOL is on DFSR (dfsrmig state 3) and the upgrade' -ForegroundColor Yellow
    Write-Host 'path is single-hop before using these artifacts.' -ForegroundColor Yellow
}
if ($failed.Count -gt 0) {
    Write-Host ''
    Write-Host ('{0} collector(s) FAILED or PARTIAL during discovery. Generated artifacts are incomplete:' -f $failed.Count) -ForegroundColor Red
    $failed | ForEach-Object { Write-Host ('  {0}: {1}' -f $_.Collector, $_.Detail) -ForegroundColor Red }
}
Write-Host ''

$engDir = Join-Path $OutputPath ('Migration-{0}-to-{1}-{2}' -f $oldName, $NewServerName, (Get-Date -Format 'yyyyMMdd'))
$csvDir = Join-Path $engDir 'tracker-import'
$engRaw = Join-Path $engDir 'raw'
foreach ($p in $engDir, $csvDir, $engRaw) { New-Item -ItemType Directory -Path $p -Force | Out-Null }

# Native exports travel with the engagement so the scripts find them next to themselves
foreach ($n in 'dhcp-export.xml','dhcp-netsh-export.txt','printers.printerExport','lanmanserver-shares.reg','roles-installed.txt','net-share.txt') {
    $f = Join-Path (Join-Path $srcDir 'raw') $n
    if (Test-Path -LiteralPath $f) { Copy-Item -LiteralPath $f -Destination $engRaw -Force }
}

$script:Plan = New-Object System.Collections.ArrayList
function Write-Artifact {
    <#
      Encoding by type: .cmd/.bat ASCII with no BOM (a BOM breaks cmd.exe - the v1 bug),
      .reg UTF-16LE, everything else UTF-8 with BOM (PS 4.0 reads BOM-less files as ANSI).
    #>
    param([string]$Name, [string[]]$Lines, [string]$Phase, [string]$RunsOn, [string]$Description, [switch]$Destructive, [switch]$Runnable)
    $path = Join-Path $engDir $Name
    $text = ($Lines -join "`r`n") + "`r`n"
    switch -Regex ($Name) {
        '\.(cmd|bat)$' { [IO.File]::WriteAllText($path, ($text -replace '[^\x00-\x7F]', '-'), (New-Object System.Text.ASCIIEncoding)) }
        '\.reg$'       { [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UnicodeEncoding $false, $true)) }
        default        { [IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding $true)) }
    }
    if ($Phase) {
        [void]$script:Plan.Add((New-Object PSObject -Property ([ordered]@{
            Order = $script:Plan.Count + 1; File = $Name; Phase = $Phase; RunsOn = $RunsOn
            Destructive = [bool]$Destructive; Runnable = [bool]$Runnable; Description = $Description })))
    }
    Write-Host ('  wrote {0}' -f $Name) -ForegroundColor Gray
}

function ConvertTo-AdminUnc {
    param([string]$LocalPath, [string]$Server)
    if ($LocalPath -match '^([A-Za-z]):\\(.*)$') { return ('\\{0}\{1}$\{2}' -f $Server, $Matches[1], $Matches[2]) }
    if ($LocalPath -match '^([A-Za-z]):\\?$')    { return ('\\{0}\{1}$' -f $Server, $Matches[1]) }
    return $LocalPath
}

function Get-PsSafe { param([string]$s) if ($null -eq $s) { return '' }; $s -replace "'", "''" }

$banner = @(
    'REM ============================================================================',
    "REM  Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') from $oldName discovery (Migration toolkit v$kitVer).",
    'REM  THIS IS A DRAFT. Read every line and confirm the paths before running.',
    'REM ============================================================================',
    ''
)
$psHeader = @(
    '#Requires -Version 4.0',
    "# Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') from $oldName discovery (Migration toolkit v$kitVer).",
    '# THIS IS A DRAFT. Read every line and confirm the paths before running. PowerShell 4.0 safe.',
    ''
)

#endregion

#region -------------------------------------------------------------- Share map

$shares = @(); $roleShares = @()
if ($d.Shares -and $d.Shares.Shares) {
    $allShares  = @($d.Shares.Shares | Where-Object { $_.Path })
    $roleShares = @($allShares | Where-Object { ($ExcludeShares -contains $_.Name) -or ("$($_.ShareType)" -match 'PrintQueue|Device|IPC') -or ($_.Path -match '^[A-Za-z]:\\Windows(\\|$)') })
    $roleNames  = @($roleShares | ForEach-Object { $_.Name })
    $shares     = @($allShares | Where-Object { $roleNames -notcontains $_.Name })
}
if ($roleShares.Count -gt 0) {
    $roleShares | Select-Object Name, Path, Description | Export-Csv (Join-Path $engDir '00-RoleManaged-Shares.csv') -NoTypeInformation -Encoding UTF8
    Write-Host ('  {0} role-managed share(s) excluded: {1}' -f $roleShares.Count, (($roleShares | ForEach-Object { $_.Name }) -join ', ')) -ForegroundColor Yellow
}

$override = @{}
if ($ShareMap) {
    if (-not (Test-Path -LiteralPath $ShareMap)) { throw "ShareMap not found: $ShareMap" }
    foreach ($row in (Import-Csv -LiteralPath $ShareMap)) { if ($row.ShareName) { $override[$row.ShareName] = $row } }
    Write-Host ('  using edited share map {0} ({1} rows)' -f $ShareMap, $override.Count) -ForegroundColor Cyan
}

$shareMapAll = foreach ($s in $shares) {
    $dest = Join-Path $ConsolidationRoot $s.Name
    $include = 'Yes'
    if ($override.ContainsKey($s.Name)) {
        $o = $override[$s.Name]
        if ($o.DestPath) { $dest = $o.DestPath }
        if ($o.Include -and $o.Include -match '^(n|no|false|0)$') { $include = 'No' }
    }
    New-Object PSObject -Property ([ordered]@{
        Include     = $include
        ShareName   = $s.Name
        SourcePath  = $s.Path
        SourceUnc   = (ConvertTo-AdminUnc -LocalPath $s.Path -Server $oldName)
        DestPath    = $dest
        SizeGB      = $s.Size.GB
        Files       = $s.Size.Files
        ABE         = ($s.FolderEnumerationMode -eq 'AccessBased')
        Encrypted   = $s.EncryptData
        Caching     = $s.CachingMode
        Description = $s.Description
    })
}
$shareMapAll = @($shareMapAll)
$shareMapAll | Export-Csv (Join-Path $engDir '00-Share-Map.csv') -NoTypeInformation -Encoding UTF8
$mapRows = @($shareMapAll | Where-Object { $_.Include -eq 'Yes' })
Write-Host ('  wrote 00-Share-Map.csv ({0} shares, {1} included). Edit DestPath/Include and rerun with -ShareMap.' -f $shareMapAll.Count, $mapRows.Count) -ForegroundColor Gray

$totalGB = ($mapRows | Measure-Object -Property SizeGB -Sum).Sum
if (-not $totalGB) { $totalGB = 0 }
$dedupOn = @($d.Storage.Deduplication | Where-Object { $_.Enabled })

#endregion

#region -------------------------------------------------------------- 01 Roles

$installedRoles = @($d.Roles | Where-Object { $_.FeatureType -eq 'Role' })
$installedFeat  = @($d.Roles | Where-Object { $_.FeatureType -ne 'Role' })
$carryForward = @('AD-Domain-Services','DNS','DHCP','FS-FileServer','Print-Services','Print-Server',
                  'FS-Resource-Manager','FS-DFS-Namespace','FS-DFS-Replication','Web-Server','FS-Data-Deduplication')

$roleLines = $psHeader + @(
    '<#',
    "  Role installation for $NewServerName. Every role and feature present on $oldName is listed",
    '  by its exact name (v1 matched substrings of a table and installed the wrong things).',
    '',
    '  Do NOT install everything the source had. Each role you carry forward is a role you own for',
    '  the next five years. Core file/print/AD/DNS/DHCP roles are active; the rest is commented out.',
    '',
    '  AD CS and Network Policy Server are NOT installed from this file. Each is its own workstream',
    '  (Invoke-CADiscovery.ps1 / Invoke-NpsDiscovery.ps1).',
    '#>',
    '',
    '$install = @(')
foreach ($r in $installedRoles) {
    $c = '  # '; if ($carryForward -contains $r.Name) { $c = '    ' }
    $roleLines += ("{0}'{1}'   # {2}" -f $c, $r.Name, $r.DisplayName)
}
$roleLines += '    # --- role services and features on the source (uncomment as needed) ---'
foreach ($r in $installedFeat) {
    $c = '  # '; if ($carryForward -contains $r.Name) { $c = '    ' }
    $roleLines += ("{0}'{1}'   # {2}" -f $c, $r.Name, $r.DisplayName)
}
if ($installedRoles.Count -eq 0 -and $installedFeat.Count -eq 0) { $roleLines += '    # Roles collector did not run or failed on the source - see LEDGER.md' }
$roleLines += @(
    ')',
    '$install = @($install | Where-Object { $_ })',
    'if ($install.Count -eq 0) { Write-Host ''Nothing selected.''; return }',
    '',
    'Import-Module ServerManager',
    '$result = Install-WindowsFeature -Name $install -IncludeManagementTools',
    '$result | Format-List Success, RestartNeeded, ExitCode',
    'if ("$($result.RestartNeeded)" -eq ''Yes'') { Write-Host ''A restart is required before continuing (printers, DHCP).'' -ForegroundColor Yellow }',
    '',
    '# Verify',
    'Get-WindowsFeature -Name $install | Select-Object Name, InstallState | Sort-Object Name'
)
Write-Artifact -Name '01-Install-Roles.ps1' -Lines $roleLines -Phase 'Build' -RunsOn 'Destination' -Runnable `
    -Description 'Install the selected roles/features (exact names from the source).'

#endregion

#region -------------------------------------------------------------- 02 Shares (default + registry fallback)

$shareLines = $psHeader + @(
    '<#',
    "  Share creation for $NewServerName. Generated from $oldName. Default method.",
    '',
    "  Consolidation root: $ConsolidationRoot. Review 00-Share-Map.csv first.",
    '  Robocopy carries NTFS ACLs. This script sets SHARE-level permissions only.',
    '  Safe to run before the data lands. Re-runnable: existing shares are skipped.',
    '#>',
    '',
    '$ErrorActionPreference = ''Stop''',
    ''
)
foreach ($m in $mapRows) {
    $src = $shares | Where-Object { $_.Name -eq $m.ShareName } | Select-Object -First 1
    $sz = ''; if ($m.SizeGB) { $sz = ", $($m.SizeGB) GB" }
    $shareLines += ('# --- {0}  (source: {1}{2})' -f $m.ShareName, $m.SourcePath, $sz)
    $shareLines += ("if (-not (Get-SmbShare -Name '{0}' -ErrorAction SilentlyContinue)) {{" -f (Get-PsSafe $m.ShareName))
    $shareLines += ("    New-Item -Path '{0}' -ItemType Directory -Force | Out-Null" -f (Get-PsSafe $m.DestPath))
    $sa = @("-Name '$(Get-PsSafe $m.ShareName)'", "-Path '$(Get-PsSafe $m.DestPath)'")
    if ($m.Description) { $sa += "-Description '$(Get-PsSafe $m.Description)'" }
    if ("$($m.ABE)" -eq 'True') { $sa += '-FolderEnumerationMode AccessBased' }
    if ($m.Caching) { $sa += "-CachingMode $($m.Caching)" }
    if ("$($m.Encrypted)" -eq 'True') { $sa += '-EncryptData $true' }
    # New-SmbShare grants Everyone Read by default; start with an explicit list instead
    $grants = @($src.SharePermissions | Where-Object { $_.AccountName -and "$($_.AccessControlType)" -ne 'Deny' -and "$($_.AccessControlType)" -ne '1' })
    $full   = @($grants | Where-Object { "$($_.AccessRight)" -in 'Full','0' } | ForEach-Object { "'$(Get-PsSafe $_.AccountName)'" })
    $change = @($grants | Where-Object { "$($_.AccessRight)" -in 'Change','1' } | ForEach-Object { "'$(Get-PsSafe $_.AccountName)'" })
    $read   = @($grants | Where-Object { "$($_.AccessRight)" -in 'Read','2' } | ForEach-Object { "'$(Get-PsSafe $_.AccountName)'" })
    if ($full.Count)   { $sa += ('-FullAccess {0}' -f ($full -join ',')) }
    if ($change.Count) { $sa += ('-ChangeAccess {0}' -f ($change -join ',')) }
    if ($read.Count)   { $sa += ('-ReadAccess {0}' -f ($read -join ',')) }
    if (-not ($full.Count + $change.Count + $read.Count)) { $sa += "-ReadAccess 'Everyone'   # source share permissions unknown - FIX BEFORE RUNNING" }
    $shareLines += ('    New-SmbShare {0} | Out-Null' -f ($sa -join ' '))
    foreach ($perm in @($src.SharePermissions | Where-Object { $_.AccountName -and ("$($_.AccessControlType)" -eq 'Deny' -or "$($_.AccessControlType)" -eq '1') })) {
        $shareLines += ("    Block-SmbShareAccess -Name '{0}' -AccountName '{1}' -Force | Out-Null" -f (Get-PsSafe $m.ShareName), (Get-PsSafe $perm.AccountName))
    }
    $shareLines += ("    Write-Host 'Created {0}'" -f (Get-PsSafe $m.ShareName))
    $shareLines += ("}} else {{ Write-Host 'Exists  {0}' }}" -f (Get-PsSafe $m.ShareName))
    $shareLines += ''
}
if ($mapRows.Count -eq 0) { $shareLines += '# No shares to create (none found, all excluded, or the Shares collector failed - see LEDGER.md).' }
$shareLines += @(
    '# Verify',
    'Get-SmbShare | Where-Object { $_.Name -notmatch ''\$$'' } | Select-Object Name, Path, FolderEnumerationMode, CachingMode | Format-Table -AutoSize',
    'Get-SmbShare | Where-Object { $_.Name -notmatch ''\$$'' } | ForEach-Object { Get-SmbShareAccess -Name $_.Name } | Format-Table -AutoSize'
)
Write-Artifact -Name '02-New-Shares.ps1' -Lines $shareLines -Phase 'Pre-stage' -RunsOn 'Destination' -Runnable `
    -Description 'Create shares with share-level permissions (default method, re-runnable).'

# ---- 02b registry fallback: the LanmanServer key with paths remapped to the share map
$regSrc = Join-Path $engRaw 'lanmanserver-shares.reg'
if (Test-Path -LiteralPath $regSrc) {
    $regText = [IO.File]::ReadAllText($regSrc) -replace "\\\r?\n\s*", ''
    $keep = @{}; foreach ($m in $mapRows) { $keep[$m.ShareName] = $m.DestPath }
    $outReg = New-Object System.Collections.ArrayList
    [void]$outReg.Add('Windows Registry Editor Version 5.00')
    [void]$outReg.Add('')
    $section = $null
    $remapped = 0
    foreach ($line in ($regText -split "\r?\n")) {
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1]; [void]$outReg.Add(''); [void]$outReg.Add($line); continue }
        if (-not $section -or $line -notmatch '^"(.+?)"=(.*)$') { continue }
        $name = $Matches[1]; $val = $Matches[2]
        if (-not $keep.ContainsKey($name)) { continue }   # role-managed or excluded shares are left out
        if ($section -match '\\Shares$' -and $val -match '^hex\(7\):(.*)$') {
            $bytes = [byte[]]@($Matches[1].Split(',') | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_.Trim(), 16) })
            $parts = [Text.Encoding]::Unicode.GetString($bytes).Split([char]0)
            $parts = @($parts | ForEach-Object { if ($_ -like 'Path=*') { 'Path=' + $keep[$name] } else { $_ } })
            $newBytes = [Text.Encoding]::Unicode.GetBytes(($parts -join [char]0))
            $val = 'hex(7):' + (($newBytes | ForEach-Object { '{0:x2}' -f $_ }) -join ',')
            $remapped++
        }
        [void]$outReg.Add(('"{0}"={1}' -f $name, $val))
    }
    Write-Artifact -Name '02b-Shares-Registry-Fallback.reg' -Lines $outReg
    Write-Artifact -Name '02b-Import-Shares-Registry.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  FALLBACK share import (the v1 method): LanmanServer\Shares with paths remapped to',
        'REM  00-Share-Map.csv. Use only if 02-New-Shares.ps1 is not an option.',
        'REM  WARNINGS:',
        'REM   - Every share in the file goes live as soon as the Server service restarts,',
        'REM     even if its data has not finished copying.',
        'REM   - Destination folders must already exist (robocopy seed creates them).',
        'REM   - Share-level security comes from the source (Shares\Security). NTFS comes from robocopy.',
        ("REM   - $remapped share path(s) remapped. Excluded/role-managed shares are not in the file."),
        '',
        'reg import "%~dp002b-Shares-Registry-Fallback.reg"',
        'if errorlevel 1 ( echo reg import FAILED & pause & exit /b 1 )',
        'echo Restarting the Server service to load the shares (drops current SMB sessions)...',
        'net stop server /y',
        'net start server',
        'net start browser 2>nul',
        '',
        'REM Verify',
        'net share',
        'pause'
    )) -Phase 'Pre-stage' -RunsOn 'Destination' -Description 'FALLBACK ONLY: import shares from the remapped registry export.'
}

#endregion

#region -------------------------------------------------------------- 03-06 Robocopy

$seedSw   = '/B /COPYALL /DCOPY:DAT /E /XJ /R:1 /W:1 /MT:32 /NFL /NDL /NP'
$finalSw  = '/B /COPYALL /DCOPY:DAT /MIR /XJ /R:3 /W:5 /MT:16 /NP /TEE'
$verifySw = '/B /COPYALL /DCOPY:DAT /MIR /XJ /L /NP'
$revSw    = '/B /COPYALL /DCOPY:DAT /E /XJ /R:1 /W:1 /MT:16 /NP /TEE'
$exclude  = '/XD "System Volume Information" "$RECYCLE.BIN" "DfsrPrivate"'

function New-RobocopyScript {
    param([string]$Title, [string]$Switches, [bool]$Reverse, [string]$LogPrefix, [string[]]$Warnings)
    $lines = @('@echo off') + $banner
    $lines += "REM  $Title"
    foreach ($w in $Warnings) { $lines += "REM  $w" }
    $lines += @('', 'setlocal', 'set LOGDIR=C:\Migration\logs', 'if not exist "%LOGDIR%" mkdir "%LOGDIR%"', '')
    foreach ($m in $mapRows) {
        if ($Reverse) {
            $src = $m.DestPath
            if ($m.DestPath -match '^([A-Za-z]):\\(.*)$') { $src = ('\\{0}\{1}$\{2}' -f $NewServerName, $Matches[1], $Matches[2]) }
            $dst = $m.SourcePath
        } else { $src = $m.SourceUnc; $dst = $m.DestPath }
        $lines += ('REM {0}' -f $m.ShareName)
        $lines += ('robocopy "{0}" "{1}" {2} {3} /LOG:"%LOGDIR%\{4}-{5}.log"' -f $src, $dst, $Switches, $exclude, $LogPrefix, ($m.ShareName -replace '[^A-Za-z0-9_\-]', '_'))
        $lines += 'if errorlevel 8 echo *** robocopy reported FAILURES for this share - read the log ***'
        $lines += ''
    }
    $lines += @('echo.', 'echo Complete. Review the logs in %LOGDIR%. Exit codes 0-7 are success, 8+ is failure.', 'pause', 'endlocal')
    return $lines
}

$seedWarn = @('No /MIR on a seeding pass. Additive only, so a mistake cannot purge the destination.',
              ('Total source data: {0} GB across {1} shares.' -f $totalGB, $mapRows.Count))
if ($dedupOn.Count -gt 0) { $seedWarn += 'SOURCE IS DEDUPLICATED. Robocopy rehydrates. Destination needs the full logical size.' }
Write-Artifact -Name '03-Robocopy-Seed.cmd' -Lines (New-RobocopyScript -Title 'SEEDING PASS - run repeatedly, days ahead, during business hours.' `
    -Switches $seedSw -Reverse $false -LogPrefix 'seed' -Warnings $seedWarn) -Phase 'Seed' -RunsOn 'Destination (pulls from source)' -Runnable `
    -Description 'Additive seed copy, repeatable.'
Write-Artifact -Name '04-Robocopy-Final.cmd' -Lines (New-RobocopyScript -Title 'FINAL PASS - only after users are off and the source shares are read-only.' `
    -Switches $finalSw -Reverse $false -LogPrefix 'final' -Warnings @(
    '*** /MIR IS ACTIVE. SOURCE IS FIRST, DESTINATION IS SECOND. ***',
    '*** A REVERSED PAIR DELETES PRODUCTION DATA. READ EVERY LINE OUT LOUD. ***')) -Phase 'Cutover' -RunsOn 'Destination' -Destructive -Runnable `
    -Description 'Final /MIR pass. Cutover window only.'
Write-Artifact -Name '05-Robocopy-Verify.cmd' -Lines (New-RobocopyScript -Title 'VERIFICATION PASS - list only, copies nothing.' `
    -Switches $verifySw -Reverse $false -LogPrefix 'verify' -Warnings @(
    'A clean final sync reports zero files and zero directories to copy.',
    'Anything non-zero is a file you are about to leave behind. Investigate before cutover.')) -Phase 'Cutover' -RunsOn 'Destination' -Runnable `
    -Description 'List-only verification; expect zero changes.'
Write-Artifact -Name '06-Robocopy-Reverse.cmd' -Lines (New-RobocopyScript -Title 'ROLLBACK ONLY - copies the destination back to the source.' `
    -Switches $revSw -Reverse $true -LogPrefix 'reverse' -Warnings @(
    'Run only during an aborted cutover, to recover work users did on the new server.',
    'No /MIR. A rollback copy is additive, never destructive.',
    'Stage this on the source before cutover night and confirm the paths. Do not write it under pressure.')) -Phase 'Rollback' -RunsOn 'Source' `
    -Description 'Rollback copy new -> old (additive).'

#endregion

#region -------------------------------------------------------------- 07-10 AD artifacts

$gpoRefs  = @($d.References | Where-Object { $_.SourceType -eq 'Group Policy' })
$gpoNames = @($gpoRefs | Select-Object -ExpandProperty Location -Unique)

$gpoLines = $psHeader + @(
    '<# Back up every GPO before editing any of them. The cheapest insurance in the migration. #>',
    '',
    'Import-Module GroupPolicy',
    '$path = ''C:\Migration\GPO-Backup''',
    'New-Item -ItemType Directory -Path $path -Force | Out-Null',
    'Backup-GPO -All -Path $path -Comment "Pre-migration $(Get-Date -Format yyyy-MM-dd)" | Select-Object DisplayName, Id | Format-Table -AutoSize',
    '',
    '# GPOs that reference the source server and will need editing (detail: 15-GPO-Map-Changes.csv):')
if ($gpoNames.Count -gt 0) { foreach ($g in $gpoNames) { $gpoLines += ('#   {0}' -f $g) } }
else { $gpoLines += '#   None found in discovery. Confirm the GroupPolicy collector did not fail or skip (LEDGER.md).' }
$gpoLines += @('', '# Restore one GPO if an edit goes wrong:', '# Restore-GPO -Name "<GPO name>" -Path $path', '',
    '# Verify the backup before you rely on it',
    '(Get-ChildItem $path -Directory | Measure-Object).Count')
if ($isDC -or $d.GroupPolicy) {
    Write-Artifact -Name '07-Backup-GPO.ps1' -Lines $gpoLines -Phase 'T-24h' -RunsOn 'Any DC' -Runnable -Description 'Back up all GPOs.'
}

$homeShare = $mapRows | Where-Object { $_.ShareName -match '^(users?|home|homes|profiles?)\$?$' } | Select-Object -First 1
$newHost = $NewServerName
if ($Strategy -in 'A','D') { $newHost = $oldName }   # the old name keeps resolving via the alias
$newHomeRoot = "\\$NewServerName\<SHARE>"
if ($homeShare) { $newHomeRoot = ('\\{0}\{1}' -f $NewServerName, $homeShare.ShareName) }
if ($Strategy -eq 'C' -and $homeShare) { $newHomeRoot = ('{0}\{1}' -f $DfsNamespace, $homeShare.ShareName) }
$refCount = 0; if ($d.AdUserPaths) { $refCount = $d.AdUserPaths.UsersReferencingThisServer }
$adProps = 'homeDirectory,homeDrive,profilePath,scriptPath,msTSHomeDirectory,msTSProfilePath'

if ($refCount -gt 0 -or $d.AdUserPaths) {
    Write-Artifact -Name '08-Export-HomeManifest.ps1' -Lines ($psHeader + @(
        '<#',
        '  Export home directory, profile, script and RDS path attributes BEFORE changing anything.',
        "  Discovery found $refCount user(s) with paths referencing $oldName. This manifest is the rollback.",
        '#>',
        '',
        'Import-Module ActiveDirectory',
        '$out = ''C:\Migration\home-manifest.csv''',
        'New-Item -ItemType Directory -Path (Split-Path $out) -Force | Out-Null',
        ("Get-ADUser -Filter * -Properties $adProps |"),
        '    Where-Object { $_.homeDirectory -or $_.profilePath -or $_.scriptPath -or $_.msTSHomeDirectory -or $_.msTSProfilePath } |',
        ("    Select-Object SamAccountName,$adProps |"),
        '    Export-Csv $out -NoTypeInformation -Encoding UTF8',
        '',
        '# Verify the file has rows before proceeding. An empty manifest is not a rollback.',
        '(Import-Csv $out | Measure-Object).Count'
    )) -Phase 'T-24h' -RunsOn 'Any DC' -Runnable -Description 'Export AD user path attributes (rollback manifest).'

    $note = ''
    if ($Strategy -in 'A','D') { $note = "Strategy $Strategy keeps \\$oldName resolving through the alias, so this step is OPTIONAL hygiene." }
    Write-Artifact -Name '09-Update-HomeDirectories.ps1' -Lines ($psHeader + @(
        '<#',
        '  Bulk repoint homeDirectory to the new server. DEFAULTS TO WHATIF: run it, read the output,',
        '  then set $Commit = $true and run again. Only after 08-Export-HomeManifest.ps1 produced rows.',
        "  $note",
        '#>',
        '',
        '$Commit  = $false',
        ("`$NewRoot = '{0}'" -f (Get-PsSafe $newHomeRoot)),
        ("`$OldName = '{0}'" -f $oldName),
        '',
        'Import-Module ActiveDirectory',
        'if (-not (Test-Path ''C:\Migration\home-manifest.csv'')) { throw ''Run 08-Export-HomeManifest.ps1 first.'' }',
        '',
        '$rx = ''^\\\\('' + [regex]::Escape($OldName) + '')(\.[^\\]+)?\\''',
        '$users = Get-ADUser -Filter * -Properties homeDirectory | Where-Object { $_.homeDirectory -match $rx }',
        'foreach ($u in $users) {',
        '    $new = "$NewRoot\$($u.SamAccountName)"',
        '    if ($Commit) { Set-ADUser -Identity $u.SamAccountName -HomeDirectory $new; Write-Host "SET    $($u.SamAccountName): $($u.homeDirectory) -> $new" }',
        '    else         { Write-Host "WHATIF $($u.SamAccountName): $($u.homeDirectory) -> $new" }',
        '}',
        '',
        '# Only users whose home path points at the OLD server are touched.',
        '# Verify: Get-ADUser -Filter * -Properties homeDirectory | Where-Object homeDirectory | Select-Object SamAccountName, homeDirectory'
    )) -Phase 'Cutover' -RunsOn 'Any DC' -Destructive -Runnable -Description 'Repoint homeDirectory (WhatIf by default).'

    Write-Artifact -Name '10-Restore-HomeManifest.ps1' -Lines ($psHeader + @(
        '<# ROLLBACK. Restores every path attribute from the manifest, including the RDS (msTS) ones. #>',
        '',
        '$Commit = $false',
        '',
        'Import-Module ActiveDirectory',
        '$rows = @(Import-Csv ''C:\Migration\home-manifest.csv'')',
        'if ($rows.Count -eq 0) { throw ''Manifest is empty. Nothing to restore.'' }',
        '',
        'foreach ($r in $rows) {',
        '    $set = @{}',
        '    foreach ($a in ''homeDirectory'',''homeDrive'',''profilePath'',''scriptPath'',''msTSHomeDirectory'',''msTSProfilePath'') { if ($r.$a) { $set[$a] = $r.$a } }',
        '    if ($set.Count -eq 0) { continue }',
        '    if ($Commit) { Set-ADUser -Identity $r.SamAccountName -Replace $set; Write-Host "RESTORED $($r.SamAccountName)" }',
        '    else         { Write-Host ("WHATIF   {0} -> {1}" -f $r.SamAccountName, (($set.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ''; '')) }',
        '}'
    )) -Phase 'Rollback' -RunsOn 'Any DC' -Destructive -Description 'Restore AD user path attributes from the manifest.'
}

#endregion

#region -------------------------------------------------------------- 11-12 DHCP and print

if ($d.Dhcp -and $d.Dhcp.Scopes) {
    $scopeCount = @($d.Dhcp.Scopes).Count
    $dnsList = ($NewServerDnsServers | ForEach-Object { "'$_'" }) -join ','
    $dhcpLines = $psHeader + @(
        '<#',
        "  DHCP import for $NewServerName. Source had $scopeCount scope(s).",
        '  Scopes are deactivated immediately after import. Activate only in the cutover runbook,',
        '  after the destination has answered DNS for a test client.',
        '#>',
        '',
        'Import-Module DhcpServer',
        '$export = Join-Path $PSScriptRoot ''raw\dhcp-export.xml''',
        'if (-not (Test-Path $export)) {',
        '    throw "raw\dhcp-export.xml not found. Fallback: netsh dhcp server import `"$PSScriptRoot\raw\dhcp-netsh-export.txt`" all"',
        '}',
        '',
        'New-Item -ItemType Directory -Path ''C:\DhcpBackup'' -Force | Out-Null',
        'Import-DhcpServer -File $export -BackupPath ''C:\DhcpBackup'' -Leases -Force',
        '',
        '# Deactivate immediately. The source is still serving.',
        'Get-DhcpServerv4Scope | Set-DhcpServerv4Scope -State InActive',
        '',
        ("Add-DhcpServerInDC -DnsName '{0}.{1}' -IPAddress {2}" -f $NewServerName, $domain, $NewServerIP),
        '',
        '# Repoint option 6 (DNS servers) while the scopes are inactive.',
        ("`$dns = @({0})" -f $dnsList))
    foreach ($sc in @($d.Dhcp.Scopes)) {
        $dhcpLines += ("Set-DhcpServerv4OptionValue -ScopeId {0} -DnsServer `$dns    # {1}" -f $sc.ScopeId, $sc.Name)
    }
    $srvOpt6 = @($d.Dhcp.ServerOptions | Where-Object { "$($_.OptionId)" -eq '6' })
    if ($srvOpt6.Count) { $dhcpLines += 'Set-DhcpServerv4OptionValue -DnsServer $dns    # server-level option 6 was set on the source' }
    $otherOpts = @($d.References | Where-Object { $_.SourceType -match 'DHCP option (43|44|66|150)' })
    if ($otherOpts.Count) {
        $dhcpLines += ''
        $dhcpLines += '# Other options pointing at the old server (review each; Set-DhcpServerv4OptionValue -OptionId N -Value ...):'
        foreach ($o in $otherOpts) { $dhcpLines += ('#   {0} {1}: {2}' -f $o.Location, $o.SourceType, $o.Value) }
    }
    $dhcpLines += @(
        '',
        '# Verify against the source before activating',
        'Get-DhcpServerv4Scope | Select-Object ScopeId, Name, StartRange, EndRange, SubnetMask, State, LeaseDuration | Format-Table -AutoSize',
        'Get-DhcpServerv4Scope | ForEach-Object { Get-DhcpServerv4OptionValue -ScopeId $_.ScopeId } | Format-Table -AutoSize',
        'Get-DhcpServerInDC',
        '# Activation (cutover): Get-DhcpServerv4Scope | Set-DhcpServerv4Scope -State Active   (and deactivate on the source)'
    )
    Write-Artifact -Name '11-Import-DHCP.ps1' -Lines $dhcpLines -Phase 'Pre-stage' -RunsOn 'Destination' -Runnable `
        -Description 'Import DHCP (scopes left inactive), authorize, set option 6.'
}

if ($d.Print -and $d.Print.Printers) {
    $printerCount = @($d.Print.Printers).Count
    Write-Artifact -Name '12-Restore-Printers.cmd' -Lines (@('@echo off') + $banner + @(
        "REM  Printer restore for $NewServerName. Source had $printerCount queue(s).",
        'REM  Print-Services must be installed and the server rebooted once (print$ must exist).',
        'REM  Cross-architecture drivers (x86 on the source) will be skipped - check the log.',
        '',
        'if not exist "%~dp0raw\printers.printerExport" ( echo raw\printers.printerExport not found & pause & exit /b 1 )',
        ('"%SystemRoot%\System32\spool\tools\printbrm.exe" -r -s \\{0} -f "%~dp0raw\printers.printerExport" -o force' -f $NewServerName),
        '',
        'REM Verify',
        'powershell -NoProfile -Command "Get-Printer | Where-Object Shared | Select-Object Name,ShareName,DriverName,PortName | Format-Table -AutoSize"',
        'pause'
    )) -Phase 'Pre-stage' -RunsOn 'Destination' -Runnable -Description 'Restore printers, drivers and ports with printbrm.'
}

#endregion

#region -------------------------------------------------------------- 13-14 Identity

$oldIP1 = $oldIPs | Select-Object -First 1
if ($Strategy -eq 'A') {
    Write-Artifact -Name '13-Identity-Cutover.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  STRATEGY A - identity transfer (old name as alias AND old IP as secondary).',
        'REM  Run the blocks in order, by hand. Each block ends with a pause to verify.',
        '',
        'REM ---- BLOCK 1: on the OLD server. Rename in place, WITHOUT demoting.',
        ('REM netdom computername {0} /add:{1}.{2}' -f $oldName, $OldServerRetiredName, $domain),
        ('REM netdom computername {0} /makeprimary:{1}.{2}' -f $oldName, $OldServerRetiredName, $domain),
        'REM shutdown /r /t 0',
        ('REM   after reboot:  netdom computername {0} /remove:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        ('REM   verify:        netdom computername {0} /enum' -f $OldServerRetiredName),
        'REM   verify:        repadmin /replsummary        (if it is a DC, it still is)',
        'pause',
        '',
        'REM ---- BLOCK 2: on the OLD server. Change its address.',
        ('REM   old address: {0}/{1} on adapter "{2}"' -f ($oldIPs -join ', '), $oldPrefix, $oldAdapter),
        ('REM   new address: {0}' -f $OldServerRetiredIP),
        $(if ($freeHint) { "REM   $freeHint" } else { 'REM' }),
        ('REM powershell -NoProfile -Command "New-NetIPAddress -InterfaceAlias ''{0}'' -IPAddress {1} -PrefixLength {2}; Remove-NetIPAddress -IPAddress {3} -Confirm:$false"' -f $oldAdapter, $OldServerRetiredIP, $oldPrefix, $oldIP1),
        'REM   then: ipconfig /registerdns, and verify replication.',
        'pause',
        '',
        ('REM ---- BLOCK 3: on {0}. Take the old address as a secondary (SkipAsSource keeps the primary for outbound).' -f $NewServerName),
        ('powershell -NoProfile -Command "New-NetIPAddress -InterfaceAlias ''{0}'' -IPAddress {1} -PrefixLength {2} -SkipAsSource $true"' -f $NewAdapterName, $oldIP1, $oldPrefix),
        'ipconfig',
        'pause',
        '',
        ('REM ---- BLOCK 4: on {0}. Take the old name as an alias (registers SPNs and DNS).' -f $NewServerName),
        ('netdom computername {0} /add:{1}.{2}' -f $NewServerName, $oldName, $domain),
        ('netdom computername {0} /enum' -f $NewServerName),
        ('setspn -L {0}' -f $NewServerName),
        'pause',
        '',
        'REM ---- BLOCK 5: explicit static DNS record for the old name.',
        ('powershell -NoProfile -Command "Add-DnsServerResourceRecordA -ZoneName ''{0}'' -Name ''{1}'' -IPv4Address ''{2}''"' -f $domain, $oldName, $NewServerIP),
        ('powershell -NoProfile -Command "Resolve-DnsName {0}.{1}"' -f $oldName, $domain),
        'pause',
        '',
        'REM ---- BLOCK 6: verify from a WORKSTATION with a REAL user account after a reboot.',
        ('REM   dir \\{0}\   and   dir \\{1}\' -f $oldName, $NewServerName),
        'REM   An admin session with cached credentials proves nothing.',
        'pause'
    )) -Phase 'Cutover' -RunsOn 'Both, block by block' -Destructive -Description 'Strategy A identity transfer.'

    Write-Artifact -Name '14-Rollback-Identity.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  STRATEGY A ROLLBACK. Reverses blocks 5 through 1. Viable until users write to the new server;',
        'REM  after that, run 06-Robocopy-Reverse.cmd first.',
        '',
        ('powershell -NoProfile -Command "Remove-DnsServerResourceRecord -ZoneName ''{0}'' -Name ''{1}'' -RRType A -RecordData {2} -Force"' -f $domain, $oldName, $NewServerIP),
        'pause',
        ('netdom computername {0} /remove:{1}.{2}' -f $NewServerName, $oldName, $domain),
        'pause',
        ('powershell -NoProfile -Command "Remove-NetIPAddress -IPAddress {0} -Confirm:$false"' -f $oldIP1),
        'pause',
        'REM ---- Restore the old server address and name (on the old server):',
        ('REM   address back to {0}/{1}' -f ($oldIPs -join ', '), $oldPrefix),
        ('REM netdom computername {0} /add:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        ('REM netdom computername {0} /makeprimary:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        'REM shutdown /r /t 0',
        'pause',
        $(if ($isDC) { 'REM ---- FSMO back (if moved): powershell -NoProfile -Command "Move-ADDirectoryServerOperationMasterRole -Identity ' + $oldName + ' -OperationMasterRole 0,1,2,3,4"' } else { 'REM' }),
        'REM ---- Restore GPOs (C:\Migration\GPO-Backup) and run 10-Restore-HomeManifest.ps1 with $Commit = $true',
        'pause'
    )) -Phase 'Rollback' -RunsOn 'Both' -Destructive -Description 'Strategy A rollback.'
}
elseif ($Strategy -eq 'D') {
    Write-Artifact -Name '13-Identity-Cutover.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  STRATEGY D - alias only, new IP. For cloud hosts (AWS/Azure) where the old primary IP',
        'REM  cannot move. Clients resolve the OLD NAME to the NEW IP; anything using the old IP',
        'REM  directly must be repointed (see REFERENCES / Remediation-Checklist: hard-coded IPs,',
        'REM  DHCP options, firewall/security-group rules, RADIUS clients, scan-to-folder).',
        'REM  Prerequisite: DNS TTL lowered at T-24h (16-DNS-TTL.ps1).',
        '',
        'REM ---- BLOCK 1: on the OLD server. Rename it (or power it off) so the name is free.',
        ('REM netdom computername {0} /add:{1}.{2}' -f $oldName, $OldServerRetiredName, $domain),
        ('REM netdom computername {0} /makeprimary:{1}.{2}' -f $oldName, $OldServerRetiredName, $domain),
        'REM shutdown /r /t 0',
        ('REM   after reboot:  netdom computername {0} /remove:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        'pause',
        '',
        'REM ---- BLOCK 2: DNS. Remove the old name''s A record(s) for the old IP, add a static one to the new IP.',
        ('powershell -NoProfile -Command "Get-DnsServerResourceRecord -ZoneName ''{0}'' -Name ''{1}'' -RRType A -ErrorAction SilentlyContinue | Format-Table HostName,RecordData,TimeToLive"' -f $domain, $oldName),
        ('powershell -NoProfile -Command "Remove-DnsServerResourceRecord -ZoneName ''{0}'' -Name ''{1}'' -RRType A -RecordData {2} -Force"' -f $domain, $oldName, $oldIP1),
        ('powershell -NoProfile -Command "Add-DnsServerResourceRecordA -ZoneName ''{0}'' -Name ''{1}'' -IPv4Address ''{2}'' -TimeToLive 00:05:00"' -f $domain, $oldName, $NewServerIP),
        'pause',
        '',
        ('REM ---- BLOCK 3: on {0}. Take the old name as an alias (SPNs + DNS registration).' -f $NewServerName),
        ('netdom computername {0} /add:{1}.{2}' -f $NewServerName, $oldName, $domain),
        ('netdom computername {0} /enum' -f $NewServerName),
        ('setspn -L {0}' -f $NewServerName),
        'pause',
        '',
        'REM ---- BLOCK 4: verify from a WORKSTATION, real user, after ipconfig /flushdns or a reboot.',
        ('REM   nslookup {0}   (must return {1})' -f $oldName, $NewServerIP),
        ('REM   dir \\{0}\   and   dir \\{1}\' -f $oldName, $NewServerName),
        'pause'
    )) -Phase 'Cutover' -RunsOn 'Both, block by block' -Destructive -Description 'Strategy D alias-only cutover.'

    Write-Artifact -Name '14-Rollback-Identity.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  STRATEGY D ROLLBACK. Reverse blocks 3 to 1. Run 06-Robocopy-Reverse.cmd first if users wrote data.',
        ('netdom computername {0} /remove:{1}.{2}' -f $NewServerName, $oldName, $domain),
        ('powershell -NoProfile -Command "Remove-DnsServerResourceRecord -ZoneName ''{0}'' -Name ''{1}'' -RRType A -RecordData {2} -Force"' -f $domain, $oldName, $NewServerIP),
        ('powershell -NoProfile -Command "Add-DnsServerResourceRecordA -ZoneName ''{0}'' -Name ''{1}'' -IPv4Address ''{2}''"' -f $domain, $oldName, $oldIP1),
        'pause',
        'REM ---- On the old server: restore its name',
        ('REM netdom computername {0} /add:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        ('REM netdom computername {0} /makeprimary:{1}.{2}' -f $OldServerRetiredName, $oldName, $domain),
        'REM shutdown /r /t 0',
        'pause'
    )) -Phase 'Rollback' -RunsOn 'Both' -Destructive -Description 'Strategy D rollback.'
}
elseif ($Strategy -eq 'B') {
    Write-Artifact -Name '13-Identity-Cutover.cmd' -Lines (@('@echo off') + $banner + @(
        'REM  STRATEGY B - clean cut. No alias, no IP takeover. The old server keeps its name and address',
        'REM  and simply stops serving. Rollback = revert GPO and DNS, re-share on the old server.',
        '',
        'REM ---- 1. Make the old shares read-only (quiesce step in the runbook).',
        'REM ---- 2. Update every GPO reference (15-GPO-Map-Changes.csv).',
        'REM ---- 3. Update every static reference (Remediation-Checklist.md).',
        'REM ---- 4. Verify from a workstation with a real user after a reboot.',
        'pause'
    )) -Phase 'Cutover' -RunsOn 'n/a (checklist)' -Description 'Strategy B checklist.'
}
else {
    $cutC = @('@echo off') + $banner + @(
        'REM  STRATEGY C - DFS namespace target swap.',
        ('REM  Namespace: {0}' -f $DfsNamespace),
        'REM  Stage one (adding targets and repointing clients) happened weeks ago. Cutover night is a toggle.',
        '')
    foreach ($m in $mapRows) { $cutC += ('powershell -NoProfile -Command "New-DfsnFolderTarget -Path ''{0}\{1}'' -TargetPath ''\\{2}\{1}'' -State Offline"' -f $DfsNamespace, $m.ShareName, $NewServerName) }
    $cutC += @('pause', 'REM ---- after the final data sync, flip each folder:', '')
    foreach ($m in $mapRows) { $cutC += ('powershell -NoProfile -Command "Set-DfsnFolderTarget -Path ''{0}\{1}'' -TargetPath ''\\{2}\{1}'' -State Offline; Set-DfsnFolderTarget -Path ''{0}\{1}'' -TargetPath ''\\{3}\{1}'' -State Online"' -f $DfsNamespace, $m.ShareName, $oldName, $NewServerName) }
    $cutC += @('', 'REM Verify', ('powershell -NoProfile -Command "Get-DfsnFolderTarget -Path ''{0}\*''"' -f $DfsNamespace), 'pause')
    Write-Artifact -Name '13-Identity-Cutover.cmd' -Lines $cutC -Phase 'Cutover' -RunsOn 'Namespace server' -Destructive -Description 'Strategy C DFS target swap.'

    $rbC = @('@echo off') + $banner + @('REM  STRATEGY C ROLLBACK. Toggle the targets back. Seconds, not hours.', '')
    foreach ($m in $mapRows) { $rbC += ('powershell -NoProfile -Command "Set-DfsnFolderTarget -Path ''{0}\{1}'' -TargetPath ''\\{2}\{1}'' -State Offline; Set-DfsnFolderTarget -Path ''{0}\{1}'' -TargetPath ''\\{3}\{1}'' -State Online"' -f $DfsNamespace, $m.ShareName, $NewServerName, $oldName) }
    $rbC += @('', 'REM If users wrote to the new server first, run 06-Robocopy-Reverse.cmd before toggling.', 'pause')
    Write-Artifact -Name '14-Rollback-Identity.cmd' -Lines $rbC -Phase 'Rollback' -RunsOn 'Namespace server' -Destructive -Description 'Strategy C rollback.'
}

#endregion

#region -------------------------------------------------------------- 15-18 Data-driven extras

# 15 GPO drive / printer maps referencing the old server
$gpoMapRows = New-Object System.Collections.ArrayList
$idRx = '\\\\(' + ((@($oldName, $oldFqdn) + $oldIPs | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?=\\)'
foreach ($g in @($d.GroupPolicy)) {
    foreach ($m in @($g.DriveMaps)) {
        if ($m.Path -and $m.Path -match $idRx) {
            [void]$gpoMapRows.Add((New-Object PSObject -Property ([ordered]@{ GPO = $g.Name; Linked = $g.IsLinked; Type = 'Drive map'; Item = $m.Letter; Action = $m.Action
                CurrentPath = $m.Path; ProposedPath = ([regex]::Replace($m.Path, $idRx, '\\' + $newHost)) })))
        }
    }
    foreach ($m in @($g.PrinterMaps)) {
        if ($m.Path -and $m.Path -match $idRx) {
            [void]$gpoMapRows.Add((New-Object PSObject -Property ([ordered]@{ GPO = $g.Name; Linked = $g.IsLinked; Type = 'Printer map'; Item = $m.Name; Action = $m.Action
                CurrentPath = $m.Path; ProposedPath = ([regex]::Replace($m.Path, $idRx, '\\' + $newHost)) })))
        }
    }
}
if ($gpoMapRows.Count -gt 0) {
    $gpoMapRows | Export-Csv (Join-Path $engDir '15-GPO-Map-Changes.csv') -NoTypeInformation -Encoding UTF8
    Write-Host ('  wrote 15-GPO-Map-Changes.csv ({0} maps)' -f $gpoMapRows.Count) -ForegroundColor Gray
}

# 16 DNS TTL lowering + restore
$dnsRecs = @($d.Dns.RecordsPointingHere)
if ($dnsRecs.Count -gt 0) {
    $ttlLines = $psHeader + @(
        '<#',
        '  T-24h: lower the TTL on every DNS record that points at the old server to 5 minutes,',
        '  so the cutover propagates quickly. -Restore puts the original TTLs back (T+7d).',
        '#>',
        'param([switch]$Restore, [switch]$Commit)',
        'Import-Module DnsServer',
        '$records = @(')
    foreach ($r in $dnsRecs) {
        $ttl = $r.TTL; if (-not $ttl) { $ttl = '01:00:00' }
        $ttlLines += ("    @{{ Zone = '{0}'; Name = '{1}'; Type = '{2}'; OriginalTTL = '{3}' }}" -f (Get-PsSafe $r.Zone), (Get-PsSafe $r.Name), $r.Type, $ttl)
    }
    $ttlLines += @(
        ')',
        'foreach ($x in $records) {',
        '    $target = [TimeSpan]::Parse(''00:05:00''); if ($Restore) { $target = [TimeSpan]::Parse($x.OriginalTTL) }',
        '    foreach ($old in @(Get-DnsServerResourceRecord -ZoneName $x.Zone -Name $x.Name -RRType $x.Type -ErrorAction SilentlyContinue)) {',
        '        $new = $old.Clone(); $new.TimeToLive = $target',
        '        if ($Commit) { Set-DnsServerResourceRecord -ZoneName $x.Zone -OldInputObject $old -NewInputObject $new; Write-Host "SET    $($x.Name).$($x.Zone) $($x.Type) TTL $target" }',
        '        else         { Write-Host "WHATIF $($x.Name).$($x.Zone) $($x.Type) TTL $($old.TimeToLive) -> $target  (rerun with -Commit)" }',
        '    }',
        '}',
        '# Verify',
        'foreach ($x in $records) { Get-DnsServerResourceRecord -ZoneName $x.Zone -Name $x.Name -RRType $x.Type -ErrorAction SilentlyContinue | Select-Object HostName, RecordType, TimeToLive }'
    )
    Write-Artifact -Name '16-DNS-TTL.ps1' -Lines $ttlLines -Phase 'T-24h' -RunsOn 'A DNS server' -Runnable `
        -Description 'Lower (or -Restore) TTL on records pointing at the old server. WhatIf unless -Commit.'
}

# 17 SMB1 audit (the only write to the source in the playbook)
$smb1Note = 'unknown'
if ($d.SmbConfig.Server) { $smb1Note = "$($d.SmbConfig.Server.EnableSMB1Protocol)" }
$smb1Sessions = @($d.Shares.ActiveSessions | Where-Object { "$($_.Dialect)" -like '1*' } | ForEach-Object { $_.ClientComputerName } | Select-Object -Unique)
Write-Artifact -Name '17-SMB1-Audit.ps1' -Lines ($psHeader + @(
    '<#',
    "  SMB1 audit on the SOURCE ($oldName). SMB1 enabled at discovery: $smb1Note.",
    ("  SMB1 clients connected at discovery: {0}" -f $(if ($smb1Sessions.Count) { $smb1Sessions -join ', ' } else { 'none seen' })),
    '  Server 2019+ ships without SMB1. Anything still using it (old MFPs, NAS, scanners) breaks.',
    '  -Enable turns auditing on (the one deliberate write to the source); default just reads the log.',
    '#>',
    'param([switch]$Enable, [int]$Days = 14)',
    'if ($Enable) {',
    '    if ((Get-Command Set-SmbServerConfiguration).Parameters.ContainsKey(''AuditSmb1Access'')) {',
    '        Set-SmbServerConfiguration -AuditSmb1Access $true -Force; Write-Host ''SMB1 access auditing enabled. Read it again in a week.''',
    '    } else { Write-Host ''This OS has no AuditSmb1Access setting. Sample Get-SmbSession dialects instead (discovery -SampleMinutes).'' -ForegroundColor Yellow }',
    '}',
    '$ev = @(Get-WinEvent -FilterHashtable @{ LogName = ''Microsoft-Windows-SMBServer/Audit''; Id = 3000; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction SilentlyContinue)',
    'Write-Host ("SMB1 audit events in the last {0} days: {1}" -f $Days, $ev.Count)',
    '$ev | ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq ''ClientName'' } | ForEach-Object { $_.''#text'' } } | Group-Object | Sort-Object Count -Descending | Format-Table Name, Count',
    'Get-SmbSession | Where-Object { "$($_.Dialect)" -like ''1*'' } | Select-Object ClientComputerName, ClientUserName, Dialect'
)) -Phase 'T-14d' -RunsOn 'Source' -Runnable -Description 'Find SMB1 clients before the move (optional -Enable).'

# 18 FSMO transfer
if ($isDC) {
    Write-Artifact -Name '18-Transfer-FSMO.ps1' -Lines ($psHeader + @(
        "<# Transfer all FSMO roles to $NewServerName (a promoted, replicating DC). Transfer, never seize, while $oldName is online. #>",
        'param([switch]$Commit)',
        'Import-Module ActiveDirectory',
        'netdom query fsmo',
        'repadmin /replsummary',
        ("if (-not `$Commit) {{ Write-Host 'WHATIF: would move SchemaMaster, DomainNamingMaster, PDCEmulator, RIDMaster, InfrastructureMaster to {0}. Rerun with -Commit.'; return }}" -f $NewServerName),
        ("Move-ADDirectoryServerOperationMasterRole -Identity '{0}' -OperationMasterRole SchemaMaster, DomainNamingMaster, PDCEmulator, RIDMaster, InfrastructureMaster -Confirm:`$false" -f $NewServerName),
        '# Verify',
        'netdom query fsmo',
        '# The PDC emulator is the domain time source: point it at external NTP on the new DC.',
        '# w32tm /config /manualpeerlist:"0.pool.ntp.org 1.pool.ntp.org" /syncfromflags:manual /reliable:yes /update'
    )) -Phase 'Cutover' -RunsOn 'New DC' -Destructive -Runnable -Description 'Transfer FSMO roles (WhatIf unless -Commit).'
}

#endregion

#region -------------------------------------------------------------- Checklist

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("# Remediation checklist - $oldName to $NewServerName")
[void]$sb.AppendLine('')
[void]$sb.AppendLine("Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') from discovery of $oldFqdn (toolkit $srcKit). Strategy $Strategy.")
[void]$sb.AppendLine('')
if ($failed.Count -gt 0) {
    [void]$sb.AppendLine('## Discovery gaps')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('These collectors failed or were partial. This checklist is incomplete until they are rerun.')
    [void]$sb.AppendLine('')
    foreach ($f in $failed) { [void]$sb.AppendLine("- [ ] **RERUN** $($f.Collector): $($f.Detail)") }
    [void]$sb.AppendLine('')
}
if ($skipped.Count -gt 0) {
    [void]$sb.AppendLine('<details><summary>Skipped collectors (expected when the role is absent)</summary>')
    [void]$sb.AppendLine('')
    foreach ($f in $skipped) { [void]$sb.AppendLine("- $($f.Collector): $($f.Detail)") }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('</details>')
    [void]$sb.AppendLine('')
}
foreach ($sev in 'Blocker','High','Medium','Low','Info') {
    $rows = @($d.References | Where-Object { $_.Severity -eq $sev })
    if ($rows.Count -eq 0) { continue }
    [void]$sb.AppendLine("## $sev ($($rows.Count))")
    [void]$sb.AppendLine('')
    foreach ($r in ($rows | Sort-Object SourceType, Location)) {
        [void]$sb.AppendLine("- [ ] **$($r.SourceType)** - $($r.Location)")
        if ($r.Value)       { [void]$sb.AppendLine("      - Value: ``$(ConvertTo-MdCell $r.Value 300)``") }
        if ($r.MatchedOn)   { [void]$sb.AppendLine("      - Matched on: ``$($r.MatchedOn)``") }
        if ($r.Remediation) { [void]$sb.AppendLine("      - Action: $($r.Remediation)") }
    }
    [void]$sb.AppendLine('')
}
if ($Strategy -eq 'D') {
    [void]$sb.AppendLine('## Strategy D: things that use the old IP directly (the alias does not cover these)')
    [void]$sb.AppendLine('')
    foreach ($item in 'Hard-coded IPs in drive maps, scripts, app configs and ODBC DSNs (REFERENCES rows matched on the IP)',
                      'DHCP options 6/43/44/66/150 holding the old IP',
                      'Firewall / security-group / NSG rules and VPN profiles naming the old IP',
                      'RADIUS clients, LDAP binds, syslog/SNMP targets, scan-to-folder on MFPs') {
        [void]$sb.AppendLine("- [ ] $item")
    }
    [void]$sb.AppendLine('')
}
[void]$sb.AppendLine('## Not visible to discovery')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Ask the client. The script runs on the server, so it cannot see any of these.')
[void]$sb.AppendLine('')
foreach ($item in @(
    'Manually mapped drives never delivered by GPO',
    'ODBC data sources configured on individual workstations',
    'MFP and scanner scan-to-folder destinations',
    'UNC paths inside application config files on other servers',
    'Backup jobs on other systems targeting this server',
    'Anything with a monthly, quarterly or annual run cycle',
    'Remote and hybrid users and how they reach these resources')) {
    [void]$sb.AppendLine("- [ ] $item")
}
if ($legacy) { [void]$sb.AppendLine('- [ ] SMB1-dependent devices: MFPs, label printers, NAS, control systems (17-SMB1-Audit.ps1)') }
if ($freeHint) { [void]$sb.AppendLine(''); [void]$sb.AppendLine("> $freeHint") }
Write-KitText -Path (Join-Path $engDir 'Remediation-Checklist.md') -Text $sb.ToString()
Write-Host '  wrote Remediation-Checklist.md' -ForegroundColor Gray

#endregion

#region -------------------------------------------------------------- Runbook

$rb = New-Object System.Text.StringBuilder
[void]$rb.AppendLine("# Cutover runbook - $oldName to $NewServerName")
[void]$rb.AppendLine('')
[void]$rb.AppendLine('| Field | Value |')
[void]$rb.AppendLine('|---|---|')
[void]$rb.AppendLine("| Source | $oldFqdn ($($oldIPs -join ', ')) |")
[void]$rb.AppendLine("| Source OS | $($d.System.OSName) |")
[void]$rb.AppendLine("| Destination | $NewServerName.$domain ($NewServerIP) |")
[void]$rb.AppendLine("| Strategy | $Strategy |")
[void]$rb.AppendLine("| Source retired as | $OldServerRetiredName at $OldServerRetiredIP |")
[void]$rb.AppendLine("| Data volume | $totalGB GB across $($mapRows.Count) shares |")
[void]$rb.AppendLine("| Source is a DC | $isDC |")
[void]$rb.AppendLine('')
[void]$rb.AppendLine('## Abort criteria')
[void]$rb.AppendLine('')
[void]$rb.AppendLine('Agreed before the window opens. Decision time: ____________')
[void]$rb.AppendLine('')
[void]$rb.AppendLine('- Not complete and verified by the agreed end time plus 90 minutes: roll back.')
[void]$rb.AppendLine('- AD replication failing after 30 minutes of troubleshooting: roll back.')
[void]$rb.AppendLine('- More than one core service broken simultaneously: roll back.')
[void]$rb.AppendLine('- One service broken, everything else working: fix forward.')
[void]$rb.AppendLine('')
$steps = New-Object System.Collections.ArrayList
foreach ($s in @(
    @('T-14d', 'Run 17-SMB1-Audit.ps1 -Enable on the source (if SMB1 is on)', '17-SMB1-Audit.ps1 after a week', 'Free'),
    @('T-7d',  'Reduce DHCP lease to 30 minutes on the source', 'Get-DhcpServerv4Scope | Select ScopeId, LeaseDuration', 'Free'),
    @('T-7d',  'Rerun discovery on the source; diff against the first run', 'LEDGER.md all green', 'Free'),
    @('T-24h', 'Run 16-DNS-TTL.ps1 -Commit', 'Records show TTL 00:05:00', 'Free'),
    @('T-24h', 'Run 07-Backup-GPO.ps1', 'Backup folder count = GPO count', 'Free'),
    @('T-24h', 'Run 08-Export-HomeManifest.ps1', 'CSV has rows', 'Free'),
    @('T-24h', 'Verify a restorable backup of the source (system state if DC)', 'Restore test on the backup console', 'Free'),
    @('T-24h', 'Confirm 06-Robocopy-Reverse.cmd is staged on the source', 'Read every path in the file', 'Free'),
    @('T-0',   'Notify users, confirm nobody is working', 'Get-SmbSession', 'Free'),
    @('T+0m',  'Close SMB sessions and open files on the source', 'Get-SmbSession; Get-SmbOpenFile', 'Free'),
    @('T+5m',  'Set source shares read-only (not unshared)', 'Get-SmbShareAccess on each share', 'Seconds'),
    @('T+10m', 'Run 04-Robocopy-Final.cmd', 'Review the log tail for failures', 'Free'),
    @('T+??',  'Run 05-Robocopy-Verify.cmd', 'Zero files and zero dirs to copy', 'Free'))) { [void]$steps.Add($s) }
if ($isDC) { [void]$steps.Add(@('T+??', 'Run 18-Transfer-FSMO.ps1 -Commit', 'netdom query fsmo', 'Minutes')) }
foreach ($s in @(
    @('T+??', "Run 13-Identity-Cutover.cmd (strategy $Strategy), block by block", 'netdom computername /enum after each', 'Minutes to hours'),
    @('T+??', 'Activate DHCP on the destination, deactivate on the source', 'ipconfig /release && /renew on a test client', 'Seconds'),
    @('T+??', 'Update GPOs per 15-GPO-Map-Changes.csv / Remediation-Checklist.md', 'gpupdate /force on a test workstation', 'Seconds'),
    @('T+??', 'Run 09-Update-HomeDirectories.ps1 (WhatIf first)', 'Get-ADUser homeDirectory spot check', 'Minutes'),
    @('T+??', 'Update static references per Remediation-Checklist.md', 'Per-device verification', 'Varies'),
    @('T+??', 'Verify from a workstation, real user, after a reboot', 'Drive maps, printers, open and save a file, LOB transaction', 'n/a'),
    @('T+??', 'dcdiag and repadmin /replsummary clean (if DCs involved)', 'Zero failures', 'n/a'),
    @('T+1d', 'Run Invoke-ServerBaseline.ps1 -CompareTo <source discovery> on the new server', 'VERIFY.md all green', 'n/a'),
    @('T+7d', 'Run 16-DNS-TTL.ps1 -Restore -Commit', 'Original TTLs back', 'Free'),
    @('T+14d+', 'Decommission the source (demote, power off, keep 30 days); update IT Glue', 'IT Glue configs for both servers updated', 'n/a'))) { [void]$steps.Add($s) }
[void]$rb.AppendLine('## Sequence')
[void]$rb.AppendLine('')
[void]$rb.AppendLine('| When | Step | Verification | Undo cost | Actual time | Done |')
[void]$rb.AppendLine('|---|---|---|---|---|---|')
foreach ($s in $steps) { [void]$rb.AppendLine("| $($s[0]) | $($s[1]) | $($s[2]) | $($s[3]) | | [ ] |") }
[void]$rb.AppendLine('')
[void]$rb.AppendLine('## Point of no return')
[void]$rb.AppendLine('')
[void]$rb.AppendLine('The first user write to the destination. Everything before that reverses with 14-Rollback-Identity.cmd')
[void]$rb.AppendLine('and 10-Restore-HomeManifest.ps1. After it, run 06-Robocopy-Reverse.cmd first to recover the work.')
[void]$rb.AppendLine('')
[void]$rb.AppendLine('Time users were released to the new server: ____________')
Write-KitText -Path (Join-Path $engDir 'Cutover-Runbook.md') -Text $rb.ToString()
Write-Host '  wrote Cutover-Runbook.md' -ForegroundColor Gray

#endregion

#region -------------------------------------------------------------- Tracker CSVs, import plan, README

@($d.References) | Select-Object @{n='Severity';e={$_.Severity}}, @{n='Type';e={$_.SourceType}}, @{n='Location';e={$_.Location}},
    @{n='Value';e={$_.Value}}, @{n='MatchedOn';e={$_.MatchedOn}}, @{n='Action';e={$_.Remediation}},
    @{n='Owner';e={''}}, @{n='Status';e={'Not started'}}, @{n='Notes';e={''}} |
    Export-Csv (Join-Path $csvDir 'References.csv') -NoTypeInformation -Encoding UTF8
$ledger | Select-Object Collector, Status, Seconds, Detail | Export-Csv (Join-Path $csvDir 'Ledger.csv') -NoTypeInformation -Encoding UTF8
$shareMapAll | Select-Object Include, ShareName, SourcePath, DestPath, SizeGB, Files | Export-Csv (Join-Path $csvDir 'Shares.csv') -NoTypeInformation -Encoding UTF8
if ($d.KnownApplications) {
    @($d.KnownApplications) | Select-Object @{n='Application';e={$_.Application}}, @{n='Severity';e={$_.Severity}}, @{n='MigrationNote';e={$_.MigrationNote}},
        @{n='Owner';e={''}}, @{n='Timing';e={''}}, @{n='Status';e={'Not started'}} |
        Export-Csv (Join-Path $csvDir 'Applications.csv') -NoTypeInformation -Encoding UTF8
}
Write-Host '  wrote tracker-import CSVs' -ForegroundColor Gray

# Import plan: read by Migration.ps1 menu option 3, which runs one step at a time with confirmation
$planObj = New-Object PSObject -Property ([ordered]@{
    KitVersion = $kitVer; Source = $oldName; Destination = $NewServerName; Strategy = $Strategy
    Generated = (Get-Date).ToString('o'); Steps = @($script:Plan)
})
Write-KitText -Path (Join-Path $engDir 'import-plan.json') -Text (ConvertTo-KitJson -Tree (ConvertTo-SafeTree -Obj $planObj))

$companions = @()
foreach ($a in @($d.KnownApplications)) {
    if ($a.ServiceName -eq 'CertSvc') { $companions += '- AD CS is on the source: run `Invoke-CADiscovery.ps1` (menu 6). The CA is its own project.' }
    if ($a.ServiceName -eq 'IAS')     { $companions += '- NPS is on the source: run `Invoke-NpsDiscovery.ps1` (menu 7). RADIUS clients hold the old IP and secrets.' }
}
$readme = @(
    "# $oldName to $NewServerName (strategy $Strategy)",
    '',
    "Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') by New-MigrationArtifacts.ps1, Migration toolkit v$kitVer, from discovery made with toolkit $srcKit.",
    '',
    '## Every file here is a draft',
    '',
    'The generator knows what the source looked like. It does not know what you decided. Read each script,',
    'correct the paths, then run it. Nothing here has been executed. Destructive scripts default to WhatIf',
    'or are commented out block by block. All scripts are PowerShell 4.0 safe (2012 R2 to 2025).',
    '',
    '## Order of use',
    '',
    '| # | Phase | File | Runs on | Notes |',
    '|---|---|---|---|---|'
)
foreach ($p in $script:Plan) {
    $flag = ''; if ($p.Destructive) { $flag = 'DESTRUCTIVE / review first. ' }
    $readme += ('| {0} | {1} | {2} | {3} | {4}{5} |' -f $p.Order, $p.Phase, $p.File, $p.RunsOn, $flag, $p.Description)
}
$readme += @(
    '',
    'Menu option 3 (Migration.ps1) walks this list from `import-plan.json`: it shows each step, asks before',
    'running it, and logs to `logs\`. Steps marked DESTRUCTIVE are opened for review instead of being run.',
    '',
    '## Working documents',
    '',
    '- `Cutover-Runbook.md` - the sequence, with a column for actual times.',
    '- `Remediation-Checklist.md` - every reference to the source, by severity.',
    '- `00-Share-Map.csv` - source to destination mapping. Edit DestPath / Include, then rerun with `-ShareMap <this file>`.',
    '- `15-GPO-Map-Changes.csv` - GPO drive/printer maps naming the old server, with proposed paths.',
    '- `tracker-import\` - CSVs for the migration tracker spreadsheet.',
    '- `raw\` - native exports (DHCP, printbrm, share registry key, roles list) the scripts use.',
    '',
    '## Discovery quality',
    '',
    ('- Collectors failed/partial: {0}' -f $failed.Count),
    ('- Collectors skipped: {0}' -f $skipped.Count),
    ('- References found: {0}' -f @($d.References).Count),
    ('- Blockers: {0}' -f @($d.References | Where-Object { $_.Severity -eq 'Blocker' }).Count),
    '',
    $(if ($failed.Count -gt 0) { 'A failed collector means this artifact set is incomplete. Rerun discovery.' } else { 'All collectors that applied to this server completed.' })
)
if ($companions.Count) { $readme += @('', '## Companion workstreams', '') + $companions }
Write-Artifact -Name 'README.md' -Lines $readme

#endregion

Write-Host ''
Write-Host 'Artifacts written.' -ForegroundColor Green
Write-Host ('Folder: {0}' -f $engDir)
Write-Host ''
Write-Host 'Read README.md, then work through the files in order. Nothing has been executed.' -ForegroundColor Cyan
$engDir
