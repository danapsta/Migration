#Requires -Version 4.0
<#
.SYNOPSIS
    Toolkit self-test. Run before every commit / PR.

    1. Every .ps1/.psm1 parses (AST).
    2. PowerShell 4.0 compatibility scan: banned syntax and cmdlets (allowed only inside guarded
       compat functions in Lib\MigrationKit.psm1).
    3. Encoding: .ps1/.psm1/.md UTF-8 with BOM; .bat/.cmd ASCII, CRLF, no BOM.
    4. New-MigrationArtifacts against the synthetic fixture for strategies A, B, C and D, plus the
       share-map round trip. Every generated script must parse, pass the compat scan and have
       the right encoding.
    5. Optional PSScriptAnalyzer pass (if the module is installed).
    6. -Live: discovery and baseline (with -CompareTo) on this machine.

    Exit code = number of failures.
#>
[CmdletBinding()]
param([switch]$Live, [switch]$KeepOutput)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$script:Failures = 0
$script:Checks = 0
function Pass([string]$m) { $script:Checks++; Write-Host "  PASS  $m" -ForegroundColor Green }
function Fail([string]$m) { $script:Checks++; $script:Failures++; Write-Host "  FAIL  $m" -ForegroundColor Red }

# PS 5+ only constructs. Patterns are applied to code with comments and strings stripped (AST tokens).
$banned = [ordered]@{
    'class keyword'          = { param($tok) $tok.Kind -eq 'Class' }
    '::new()'                = { param($tok) $tok.Kind -eq 'Identifier' -and $tok.Text -eq 'new' }
    'enum keyword'           = { param($tok) $tok.Kind -eq 'Enum' }
}
$bannedCmds = 'Get-LocalUser','Get-LocalGroup','Get-LocalGroupMember','Get-TimeZone','Compress-Archive','Expand-Archive',
              'Get-ComputerInfo','Get-ItemPropertyValue','ConvertFrom-StringData2','New-TemporaryFile','Get-Clipboard','Set-Clipboard','Format-Hex'
$bannedText = @(
    @{ Name = '-AsHashtable';  Rx = '-AsHashtable\b' },
    @{ Name = 'DontShow';      Rx = 'DontShow\s*=' },
    @{ Name = 'null-conditional ?. / ??'; Rx = '\?\?|\?\.' },
    @{ Name = 'using namespace'; Rx = '^\s*using\s+namespace' }
)
# Lib functions that wrap 5.x cmdlets behind Get-Command checks
$guardedFunctions = 'Get-LocalAccountsCompat','Get-TimeZoneCompat'

function Test-Compat {
    param([string]$Path, [string]$Label)
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count) { Fail "$Label parse: $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))"; return }
    Pass "$Label parses"
    $problems = @()
    foreach ($k in $banned.Keys) { if (@($tokens | Where-Object { & $banned[$k] $_ }).Count) { $problems += $k } }
    $cmds = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($c in $cmds) {
        $name = $c.GetCommandName()
        if ($name -and $bannedCmds -contains $name) {
            $fn = $c.Parent
            while ($fn -and -not ($fn -is [System.Management.Automation.Language.FunctionDefinitionAst])) { $fn = $fn.Parent }
            if (-not ($fn -and $guardedFunctions -contains $fn.Name)) { $problems += "$name (line $($c.Extent.StartLineNumber))" }
        }
    }
    $code = ($tokens | Where-Object { $_.Kind -notin 'Comment','StringLiteral','StringExpandable','HereStringLiteral','HereStringExpandable' } | ForEach-Object { $_.Text }) -join ' '
    foreach ($b in $bannedText) { if ($code -match $b.Rx) { $problems += $b.Name } }
    # Ternary: a '?' token used as an operator (PS7 only)
    if (@($tokens | Where-Object { $_.Kind -eq 'QuestionMark' }).Count) { $problems += 'ternary ?:' }
    if ($problems.Count) { Fail "$Label PS 4.0 compat: $($problems -join ', ')" } else { Pass "$Label PS 4.0 compat" }
}

function Test-Encoding {
    param([string]$Path, [string]$Label)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $ext = [IO.Path]::GetExtension($Path).ToLower()
    $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    if ($ext -in '.bat','.cmd') {
        $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $lfOnly = ([regex]::Matches($text, "(?<!`r)`n")).Count
        if ($bom -or $nonAscii -or $lfOnly) { Fail "$Label encoding (BOM=$bom nonASCII=$nonAscii bareLF=$lfOnly)" } else { Pass "$Label ASCII/CRLF/no BOM" }
    } elseif ($ext -in '.ps1','.psm1','.md') {
        $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
        if (-not $bom -and $nonAscii) { Fail "$Label has non-ASCII characters without a UTF-8 BOM" }
        elseif (-not $bom) { Fail "$Label missing UTF-8 BOM" }
        else { Pass "$Label UTF-8 BOM" }
    } elseif ($ext -eq '.reg') {
        if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { Pass "$Label UTF-16LE" } else { Fail "$Label is not UTF-16LE" }
    }
}

Write-Host ''
Write-Host '[1-3] Source files: parse, PS 4.0 compat, encoding' -ForegroundColor Cyan
$src = @(Get-ChildItem $root -Recurse -File -Include *.ps1,*.psm1,*.bat,*.cmd,*.md | Where-Object { $_.FullName -notmatch '\\(Output|Tests\\_out)\\' })
foreach ($f in $src) {
    $rel = $f.FullName.Substring($root.Length + 1)
    if ($f.Extension -in '.ps1','.psm1') { Test-Compat -Path $f.FullName -Label $rel }
    Test-Encoding -Path $f.FullName -Label $rel
}
$ver = (Select-String -Path (Join-Path $root 'Lib\MigrationKit.psm1') -Pattern "KitVersion\s*=\s*'([^']+)'").Matches[0].Groups[1].Value
if ((Get-Content (Join-Path $root 'Docs\CHANGELOG.md') -Raw -ErrorAction SilentlyContinue) -match [regex]::Escape("## $ver")) { Pass "CHANGELOG has an entry for $ver" } else { Fail "CHANGELOG has no '## $ver' entry" }

Write-Host ''
Write-Host '[4] New-MigrationArtifacts against the synthetic fixture' -ForegroundColor Cyan
$fixture = Join-Path $PSScriptRoot 'Fixtures\SRV-OLD01-Discovery-sample'
$outRoot = Join-Path $PSScriptRoot '_out'
if (Test-Path $outRoot) { Remove-Item $outRoot -Recurse -Force }
$gen = Join-Path $root 'Scripts\New-MigrationArtifacts.ps1'
foreach ($s in 'A','B','C','D') {
    $o = Join-Path $outRoot "strategy-$s"
    $a = @{ DiscoveryPath = $fixture; NewServerName = 'SRV-NEW01'; NewServerIP = '10.0.0.21'; NewServerDnsServers = @('10.0.0.21','10.0.0.11'); Strategy = $s; OutputPath = $o; NewAdapterName = 'Ethernet0' }
    if ($s -eq 'C') { $a.DfsNamespace = '\\contoso.local\shares' }
    if ($s -eq 'A') { $a.OldServerRetiredIP = '10.0.0.20' }
    try {
        $eng = & $gen @a 6>$null 3>$null | Select-Object -Last 1
        Pass "strategy $s generated"
    } catch { Fail "strategy $s threw: $($_.Exception.Message)"; continue }
    foreach ($f in Get-ChildItem $eng -File) {
        $label = "[$s] $($f.Name)"
        if ($f.Extension -eq '.ps1') { Test-Compat -Path $f.FullName -Label $label }
        if ($f.Extension -in '.ps1','.cmd','.bat','.md','.reg') { Test-Encoding -Path $f.FullName -Label $label }
    }
    $plan = Get-Content (Join-Path $eng 'import-plan.json') -Raw | ConvertFrom-Json
    if (@($plan.Steps).Count -ge 10) { Pass "[$s] import-plan.json has $(@($plan.Steps).Count) steps" } else { Fail "[$s] import-plan.json has too few steps" }
    $shares = Get-Content (Join-Path $eng '02-New-Shares.ps1') -Raw
    if ($shares -match "New-SmbShare -Name 'Data'" -and $shares -notmatch "-Name 'NETLOGON'" -and $shares -match 'Block-SmbShareAccess' -and $shares -match "O''Brien") { Pass "[$s] 02-New-Shares: role shares excluded, deny kept, quotes escaped" } else { Fail "[$s] 02-New-Shares content" }
    $reg = Join-Path $eng '02b-Shares-Registry-Fallback.reg'
    if (Test-Path $reg) {
        $rt = [IO.File]::ReadAllText($reg)
        $ok = $true
        foreach ($m in [regex]::Matches($rt, '"([^"]+)"=hex\(7\):([0-9a-f,]+)')) {
            $bytes = [byte[]]@($m.Groups[2].Value.Split(',') | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
            $path = @([Text.Encoding]::Unicode.GetString($bytes).Split([char]0) | Where-Object { $_ -like 'Path=*' })[0]
            if ($path -ne ('Path=D:\Shares\' + $m.Groups[1].Value)) { $ok = $false }
        }
        if ($rt -match '"print\$"') { $ok = $false }
        if ($ok) { Pass "[$s] 02b registry fallback remapped paths, excluded print`$" } else { Fail "[$s] 02b registry fallback paths" }
    } else { Fail "[$s] 02b registry fallback missing" }
    $id = Get-Content (Join-Path $eng '13-Identity-Cutover.cmd') -Raw
    switch ($s) {
        'A' { if ($id -match '-PrefixLength 23 -SkipAsSource' -and $id -match "InterfaceAlias 'Ethernet0'") { Pass '[A] prefix and adapter from discovery' } else { Fail '[A] prefix/adapter not taken from discovery' } }
        'D' { if ($id -match 'Add-DnsServerResourceRecordA' -and $id -notmatch 'SkipAsSource') { Pass '[D] alias-only cutover' } else { Fail '[D] cutover content' } }
        'C' { if ($id -match 'New-DfsnFolderTarget') { Pass '[C] DFS targets' } else { Fail '[C] DFS content' } }
        'B' { if ($id -match 'clean cut') { Pass '[B] checklist' } else { Fail '[B] content' } }
    }
    $gpo = Join-Path $eng '15-GPO-Map-Changes.csv'
    if ((Test-Path $gpo) -and @(Import-Csv $gpo).Count -eq 3) { Pass "[$s] 15-GPO-Map-Changes has 3 rows" } else { Fail "[$s] 15-GPO-Map-Changes rows" }
    $dhcp = Get-Content (Join-Path $eng '11-Import-DHCP.ps1') -Raw
    if ($dhcp -match "\`$dns = @\('10.0.0.21','10.0.0.11'\)" -and $dhcp -match 'DHCP option 66') { Pass "[$s] DHCP option 6 list and option 66 note" } else { Fail "[$s] DHCP content" }
    if (Test-Path (Join-Path $eng 'raw\lanmanserver-shares.reg')) { Pass "[$s] raw exports copied" } else { Fail "[$s] raw exports not copied" }
}

# Share-map round trip: exclude Scans, move Data, regenerate
$first = Get-ChildItem (Join-Path $outRoot 'strategy-A') -Directory | Where-Object { $_.Name -like 'Migration-*' } | Select-Object -First 1
$map = Import-Csv (Join-Path $first.FullName '00-Share-Map.csv')
foreach ($r in $map) { if ($r.ShareName -eq 'Scans') { $r.Include = 'No' }; if ($r.ShareName -eq 'Data') { $r.DestPath = 'F:\Company\Data' } }
$edited = Join-Path $outRoot 'edited-share-map.csv'
$map | Export-Csv $edited -NoTypeInformation
$eng2 = & $gen -DiscoveryPath $fixture -NewServerName SRV-NEW01 -NewServerIP 10.0.0.21 -Strategy B -ShareMap $edited -OutputPath (Join-Path $outRoot 'roundtrip') 6>$null 3>$null | Select-Object -Last 1
$t = Get-Content (Join-Path $eng2 '02-New-Shares.ps1') -Raw
$seed = Get-Content (Join-Path $eng2 '03-Robocopy-Seed.cmd') -Raw
if ($t -match "F:\\Company\\Data" -and $t -notmatch "'Scans'" -and $seed -notmatch 'Scans') { Pass 'share-map round trip (DestPath and Include honoured)' } else { Fail 'share-map round trip' }

# PowerShell 4.0 JSON path (JavaScriptSerializer) used by the generator on 2012 R2
$env:MIGRATIONKIT_PS4_JSON = '1'
try { $eng4 = & $gen -DiscoveryPath $fixture -NewServerName SRV-NEW01 -NewServerIP 10.0.0.21 -Strategy A -OldServerRetiredIP 10.0.0.20 -NewAdapterName Ethernet0 -OutputPath (Join-Path $outRoot 'ps4json') 6>$null 3>$null | Select-Object -Last 1
      $a4 = Get-Content (Join-Path $eng4 '13-Identity-Cutover.cmd') -Raw
      $s4 = Get-Content (Join-Path $eng4 '02-New-Shares.ps1') -Raw
      if ($a4 -match '-PrefixLength 23' -and $s4 -match 'Block-SmbShareAccess' -and @(Import-Csv (Join-Path $eng4 '15-GPO-Map-Changes.csv')).Count -eq 3) { Pass 'PS 4.0 JSON reader path produces the same artifacts' } else { Fail 'PS 4.0 JSON reader path differs' } }
catch { Fail "PS 4.0 JSON reader path threw: $($_.Exception.Message)" }
finally { Remove-Item Env:\MIGRATIONKIT_PS4_JSON -ErrorAction SilentlyContinue }

# Zip input
$zip = Join-Path $outRoot 'fixture.zip'
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($fixture, $zip, 'Optimal', $true)
try { $eng3 = & $gen -DiscoveryPath $zip -NewServerName SRV-NEW01 -NewServerIP 10.0.0.21 -Strategy D -OutputPath (Join-Path $outRoot 'zip') 6>$null 3>$null | Select-Object -Last 1
      if (Test-Path (Join-Path $eng3 'README.md')) { Pass 'discovery .zip accepted' } else { Fail 'discovery .zip: no README' } } catch { Fail "discovery .zip threw: $($_.Exception.Message)" }

Write-Host ''
Write-Host '[5] PSScriptAnalyzer (optional)' -ForegroundColor Cyan
if (Get-Module -ListAvailable PSScriptAnalyzer) {
    $r = @(Invoke-ScriptAnalyzer -Path $root -Recurse -Severity Error -ExcludeRule PSAvoidUsingPlainTextForPassword, PSAvoidUsingConvertToSecureStringWithPlainText -ErrorAction SilentlyContinue | Where-Object { $_.ScriptPath -notmatch '\\Tests\\_out\\' })
    if ($r.Count) { Fail "ScriptAnalyzer errors: $($r.Count)"; $r | Select-Object -First 10 | ForEach-Object { Write-Host "        $($_.ScriptName):$($_.Line) $($_.RuleName) $($_.Message)" } } else { Pass 'ScriptAnalyzer: no errors' }
} else { Write-Host '  SKIP  PSScriptAnalyzer not installed' -ForegroundColor Yellow }

if ($Live) {
    Write-Host ''
    Write-Host '[6] Live run on this machine' -ForegroundColor Cyan
    $lo = Join-Path $outRoot 'live'
    $skip = @{}; if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { $skip.SkipElevationCheck = $true }
    try {
        & (Join-Path $root 'Scripts\Invoke-ServerDiscovery.ps1') -OutputPath $lo @skip *> $null
        $disc = Get-ChildItem $lo -Directory -Filter '*-Discovery-*' | Select-Object -Last 1
        $ledger = Get-Content (Join-Path $disc.FullName 'sections\*CollectionLedger.json') -Raw | ConvertFrom-Json
        $failed = @($ledger | Where-Object { $_.Status -eq 'Failed' })
        if ($failed.Count) { Fail "discovery: $($failed.Count) collector(s) failed: $(($failed | ForEach-Object { $_.Collector }) -join ', ')" } else { Pass "discovery ledger: $(@($ledger).Count) entries, none failed" }
        if (Test-Path "$($disc.FullName).zip") { Pass 'discovery zip written' } else { Fail 'discovery zip missing' }
        & (Join-Path $root 'Scripts\Invoke-ServerBaseline.ps1') -OutputPath $lo -CompareTo "$($disc.FullName).zip" @skip *> $null
        $base = Get-ChildItem $lo -Directory -Filter '*-Baseline-*' | Select-Object -Last 1
        foreach ($n in 'CHECKLIST.md','VERIFY.md','itglue\itglue-configuration.json','itglue\ITGLUE-CONFIGURATION.md','baseline.json') {
            if (Test-Path (Join-Path $base.FullName $n)) { Pass "baseline wrote $n" } else { Fail "baseline missing $n" }
        }
        $it = Get-Content (Join-Path $base.FullName 'itglue\itglue-configuration.json') -Raw | ConvertFrom-Json
        if ($it.Configuration.Name.Value -eq $env:COMPUTERNAME -and $it.Configuration.Name.Synced) { Pass 'ITGlue JSON: Name set and flagged synced' } else { Fail 'ITGlue JSON shape' }
    } catch { Fail "live run threw: $($_.Exception.Message)" }
}

Write-Host ''
if (-not $KeepOutput -and (Test-Path $outRoot)) { Remove-Item $outRoot -Recurse -Force }
$color = 'Green'; if ($script:Failures) { $color = 'Red' }
Write-Host ("{0} checks, {1} failure(s)" -f $script:Checks, $script:Failures) -ForegroundColor $color
exit $script:Failures
