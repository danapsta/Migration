#Requires -Version 4.0
<#
.SYNOPSIS
    Migration toolkit menu. Started by Start-Migration.bat (which elevates), or directly from an
    elevated PowerShell. Runs on Server 2012 R2 through 2025.

    1  Export        - discovery of THIS (source) server                Invoke-ServerDiscovery.ps1
    2  Build         - generate the import plan from a discovery export  New-MigrationArtifacts.ps1
    3  Import step   - run one step of an import plan on THIS server     (reads import-plan.json)
    4  Baseline      - new hardware / VM baseline + ITGlue export        Invoke-ServerBaseline.ps1
    5  Verify        - baseline + compare against the source discovery   Invoke-ServerBaseline.ps1 -CompareTo
    6  AD CS         - certificate authority discovery                   Invoke-CADiscovery.ps1
    7  NPS           - RADIUS / NPS discovery                            Invoke-NpsDiscovery.ps1

    Everything is written under .\Output (next to this file).
#>
[CmdletBinding()]
param([ValidateSet('','1','2','3','4','5','6','7')][string]$Choice = '')

$ErrorActionPreference = 'Continue'
$kit = $PSScriptRoot
$scripts = Join-Path $kit 'Scripts'
$out = Join-Path $kit 'Output'
New-Item -ItemType Directory -Path $out -Force | Out-Null
Import-Module (Join-Path $kit 'Lib\MigrationKit.psm1') -Force -DisableNameChecking

function Read-Default {
    param([string]$Prompt, [string]$Default)
    $p = $Prompt; if ($Default) { $p = "$Prompt [$Default]" }
    $v = Read-Host $p
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim()
}
function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $false)
    $d = 'y/N'; if ($Default) { $d = 'Y/n' }
    $v = Read-Host "$Prompt ($d)"
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return ($v -match '^(y|yes)$')
}
function Select-FromList {
    param([object[]]$Items, [string]$Title, [scriptblock]$Label)
    $Items = @($Items)
    if ($Items.Count -eq 0) { return $null }
    Write-Host ''
    Write-Host $Title -ForegroundColor Cyan
    for ($i = 0; $i -lt $Items.Count; $i++) { Write-Host ('  {0,2}  {1}' -f ($i + 1), (& $Label $Items[$i])) }
    $v = Read-Host 'Number (Enter = 1, or type a full path)'
    if ([string]::IsNullOrWhiteSpace($v)) { return $Items[0] }
    if ($v -match '^\d+$' -and [int]$v -ge 1 -and [int]$v -le $Items.Count) { return $Items[[int]$v - 1] }
    if (Test-Path -LiteralPath $v) { return (Get-Item -LiteralPath $v) }
    Write-Host 'Not a valid choice.' -ForegroundColor Yellow
    return $null
}
function Select-Discovery {
    # Newest first; a folder and its .zip count once (prefer the folder)
    $items = @(Get-ChildItem -LiteralPath $out -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '-Discovery-\d{8}-\d{6}(\.zip)?$' -and $_.Name -notmatch '-Sanitized' } | Sort-Object LastWriteTime -Descending)
    $folders = @($items | Where-Object { $_.PSIsContainer } | ForEach-Object { $_.Name })
    $items = @($items | Where-Object { $_.PSIsContainer -or ($folders -notcontains $_.BaseName) })
    if ($items.Count -eq 0) {
        $p = Read-Host 'No discovery exports in Output. Path to discovery folder, zip or discovery.json'
        if ($p -and (Test-Path -LiteralPath $p)) { return (Get-Item -LiteralPath $p).FullName }
        return $null
    }
    $sel = Select-FromList -Items $items -Title 'Discovery exports (copy a source export into Output, or type its path):' -Label { param($x) '{0}   {1:yyyy-MM-dd HH:mm}' -f $x.Name, $x.LastWriteTime }
    if ($sel) { return $sel.FullName }
    return $null
}
function Invoke-Kit {
    param([string]$Script, [hashtable]$Arguments)
    $path = Join-Path $scripts $Script
    Write-Host ''
    Write-Host ("Running {0}" -f $Script) -ForegroundColor Cyan
    & $path @Arguments
}

function Start-Export {
    Write-Host ''
    Write-Host 'Export: read-only discovery of THIS server. Run it on the SOURCE server.' -ForegroundColor Cyan
    $a = @{ OutputPath = $out }
    if (Read-YesNo 'Include long-path scan (robocopy, slower on big shares)?' $false) { $a.IncludeLongPathScan = $true }
    if (Read-YesNo 'Include DHCP lease dump?' $false) { $a.IncludeDhcpLeases = $true }
    if (Read-YesNo 'Analyse logon events (which clients use this server, slower)?' $false) { $a.IncludeLogonAnalysis = $true }
    $m = Read-Default 'Minutes to sample SMB sessions / connections (0 = once)' '0'
    if ($m -match '^\d+$' -and [int]$m -gt 0) { $a.SampleMinutes = [int]$m }
    if (Read-YesNo 'Also write a sanitized copy (names/IPs tokenised) for uploading to Claude?' $true) { $a.Sanitize = $true }
    if (Read-YesNo 'Run the CA / NPS companions automatically if those roles are found?' $true) { $a.RunCompanions = $true }
    Invoke-Kit 'Invoke-ServerDiscovery.ps1' $a
}

function Start-Build {
    $disc = Select-Discovery
    if (-not $disc) { return }
    Write-Host ''
    Write-Host 'Strategies:' -ForegroundColor Cyan
    Write-Host '  A  identity transfer - new server takes the old name as an alias AND the old IP as a secondary'
    Write-Host '  B  clean cut         - no alias; every reference is repointed'
    Write-Host '  C  DFS namespace     - swap folder targets'
    Write-Host '  D  alias only, new IP - cloud hosts where the old IP cannot move (AWS / Azure)'
    $a = @{ DiscoveryPath = $disc; OutputPath = $out }
    $a.NewServerName = Read-Default 'New server name' ''
    $a.NewServerIP   = Read-Default 'New server IPv4 address' ''
    if (-not $a.NewServerName -or -not $a.NewServerIP) { Write-Host 'Name and IP are required.' -ForegroundColor Yellow; return }
    $s = (Read-Default 'Strategy (A/B/C/D)' 'A').ToUpper()
    if ($s -notin 'A','B','C','D') { Write-Host 'Unknown strategy.' -ForegroundColor Yellow; return }
    $a.Strategy = $s
    if ($s -eq 'C') { $a.DfsNamespace = Read-Default 'DFS namespace root (\\domain\root)' '' }
    $dns = Read-Default 'DNS servers for DHCP option 6, comma separated' $a.NewServerIP
    $a.NewServerDnsServers = @($dns -split '\s*,\s*' | Where-Object { $_ })
    $a.ConsolidationRoot = Read-Default 'Destination root for shares' 'D:\Shares'
    if ($s -eq 'A') {
        $a.NewAdapterName = Read-Default 'Adapter name on the new server (for the secondary IP)' 'Ethernet'
        $r = Read-Default 'Address for the OLD server after cutover (Enter = suggest from discovery)' ''
        if ($r) { $a.OldServerRetiredIP = $r }
    }
    $map = Read-Default 'Edited 00-Share-Map.csv to apply (Enter = none)' ''
    if ($map) { $a.ShareMap = $map }
    try {
        $eng = Invoke-Kit 'New-MigrationArtifacts.ps1' $a | Select-Object -Last 1
        if ($eng -and (Test-Path -LiteralPath $eng) -and (Read-YesNo 'Open the engagement folder?' $true)) { Start-Process explorer.exe -ArgumentList "`"$eng`"" }
    } catch { Write-Host ("Build failed: {0}" -f $_.Exception.Message) -ForegroundColor Red }
}

function Start-ImportStep {
    $engs = @(Get-ChildItem -LiteralPath $out -Directory -Filter 'Migration-*' -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'import-plan.json') } | Sort-Object LastWriteTime -Descending)
    $eng = Select-FromList -Items $engs -Title 'Engagement folders (build one with option 2, or copy it into Output):' -Label { param($x) $x.Name }
    if (-not $eng) { if ($engs.Count -eq 0) { Write-Host 'No engagement folders with import-plan.json in Output.' -ForegroundColor Yellow }; return }
    $plan = Read-KitJson -Path (Join-Path $eng.FullName 'import-plan.json')
    $logDir = Join-Path $eng.FullName 'logs'
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    while ($true) {
        Write-Host ''
        Write-Host ("{0} -> {1}, strategy {2}. Running on: {3}" -f $plan.Source, $plan.Destination, $plan.Strategy, $env:COMPUTERNAME) -ForegroundColor Cyan
        foreach ($s in @($plan.Steps)) {
            $done = @(Get-ChildItem -LiteralPath $logDir -Filter ("{0}-*.log" -f [IO.Path]::GetFileNameWithoutExtension($s.File)) -ErrorAction SilentlyContinue).Count
            $flag = ''; if ($s.Destructive) { $flag = ' [DESTRUCTIVE]' }
            $mark = '   '; if ($done) { $mark = 'ran' }
            Write-Host ('  {0,2} {1} {2,-10} {3,-34} {4}{5}' -f $s.Order, $mark, $s.Phase, $s.File, $s.RunsOn, $flag)
        }
        $v = Read-Host 'Step number to run, R<n> to review in Notepad, Enter to go back'
        if ([string]::IsNullOrWhiteSpace($v)) { return }
        $review = $false
        if ($v -match '^[Rr](\d+)$') { $review = $true; $v = $Matches[1] }
        $step = @($plan.Steps | Where-Object { "$($_.Order)" -eq $v }) | Select-Object -First 1
        if (-not $step) { Write-Host 'No such step.' -ForegroundColor Yellow; continue }
        $file = Join-Path $eng.FullName $step.File
        if (-not (Test-Path -LiteralPath $file)) { Write-Host "Missing $file" -ForegroundColor Yellow; continue }
        if ($review -or -not $step.Runnable -or $step.Destructive) {
            if (-not $review) { Write-Host 'This step is destructive or must be run by hand, block by block. Opening it for review.' -ForegroundColor Yellow }
            Start-Process notepad.exe -ArgumentList "`"$file`""
            continue
        }
        Write-Host ''
        Write-Host ("{0}: {1}" -f $step.File, $step.Description) -ForegroundColor Cyan
        Write-Host ("Runs on: {0}. You are on {1}." -f $step.RunsOn, $env:COMPUTERNAME)
        if ((Read-Host 'Type RUN to execute it (anything else cancels)') -cne 'RUN') { continue }
        $log = Join-Path $logDir ("{0}-{1}.log" -f [IO.Path]::GetFileNameWithoutExtension($step.File), (Get-Date -Format 'yyyyMMdd-HHmmss'))
        Push-Location $eng.FullName
        try {
            if ($step.File -like '*.ps1') {
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file 2>&1 | Tee-Object -FilePath $log
            } else {
                & cmd.exe /c "`"$file`"" 2>&1 | Tee-Object -FilePath $log
            }
            Write-Host ("Exit code {0}. Log: {1}" -f $LASTEXITCODE, $log) -ForegroundColor Gray
        } finally { Pop-Location }
    }
}

function Start-Baseline {
    param([switch]$Verify)
    $a = @{ OutputPath = $out }
    if ($Verify) {
        $disc = Select-Discovery
        if (-not $disc) { return }
        $a.CompareTo = $disc
    }
    Write-Host ''
    Write-Host 'Optional ITGlue fields (Enter to skip; anything skipped is listed as Manual):' -ForegroundColor Cyan
    foreach ($f in 'Location','InstalledBy','WarrantyExpires','PurchasedBy','Contact') {
        $v = Read-Default $f ''
        if ($v) { $a[$f] = $v }
    }
    $p = Read-Default 'Extra agent service names to look for (comma separated, e.g. your RMM)' ''
    if ($p) { $a.AgentPatterns = @($p -split '\s*,\s*' | Where-Object { $_ }) }
    Invoke-Kit 'Invoke-ServerBaseline.ps1' $a
}

function Show-Menu {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
    Write-Host (" Migration toolkit v{0}   {1}   {2}" -f (Get-KitVersion), $env:COMPUTERNAME, (Get-KitOsInfo).Caption) -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
    Write-Host '  SOURCE server'
    Write-Host '    1  Export   - discovery of this server (read only)'
    Write-Host '  Anywhere'
    Write-Host '    2  Build    - import plan + scripts from a discovery export'
    Write-Host '  DESTINATION server'
    Write-Host '    3  Import   - run one import step from a plan (asks before each)'
    Write-Host '    4  Baseline - new hardware / VM checklist + ITGlue export'
    Write-Host '    5  Verify   - baseline + compare against the source discovery'
    Write-Host '  Companions (source)'
    Write-Host '    6  AD CS discovery     7  NPS discovery'
    Write-Host ''
    Write-Host '    O  open Output folder  Q  quit'
    Write-Host ''
}

if (-not (Test-Elevated)) {
    Write-Host 'Not elevated. Close this window and use Start-Migration.bat (it asks for elevation).' -ForegroundColor Yellow
}

$first = $true
while ($true) {
    $c = $Choice
    if (-not $first -or -not $c) { Show-Menu; $c = Read-Host 'Choice' }
    $first = $false; $Choice = ''
    switch -Regex ($c) {
        '^1$' { Start-Export }
        '^2$' { Start-Build }
        '^3$' { Start-ImportStep }
        '^4$' { Start-Baseline }
        '^5$' { Start-Baseline -Verify }
        '^6$' { Invoke-Kit 'Invoke-CADiscovery.ps1' @{ OutputPath = $out } }
        '^7$' { Invoke-Kit 'Invoke-NpsDiscovery.ps1' @{ OutputPath = $out } }
        '^[Oo]$' { Start-Process explorer.exe -ArgumentList "`"$out`"" }
        '^[Qq]$' { return }
        default { Write-Host 'Choose 1-7, O or Q.' -ForegroundColor Yellow }
    }
}
