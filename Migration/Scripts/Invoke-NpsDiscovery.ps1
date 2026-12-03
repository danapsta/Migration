#Requires -Version 4.0
<#
.SYNOPSIS
    Read-only discovery of Network Policy Server (RADIUS) and Network Access Protection
    (NAP) on a Windows Server ahead of a migration. Companion to Invoke-ServerDiscovery.ps1
    and Invoke-CADiscovery.ps1.

.DESCRIPTION
    Run this ON the source server, elevated. By default it makes no changes outside its own
    output folder and does not read the NPS configuration.

    netsh nps export REQUIRES exportPSK=YES (a no-secrets export is not supported on 2012 R2),
    so reading the configuration means writing RADIUS shared secrets to disk in clear text.
    That is why it is opt-in with -ReadNpsConfig. With the switch, the script exports to a
    GUID-named file in %SystemRoot%\Temp, parses it in memory, saves a REDACTED copy in the
    output folder, then overwrites and deletes the temporary file in a finally block. That
    temporary file is the only write outside the output folder. If the process is killed
    mid-run, look for nps-*.xml in %SystemRoot%\Temp and delete it.

    Output folder:
        LEDGER.md               Section status. Read first.
        NPS-REPORT.md           Findings, RADIUS clients, observed usage.
        findings.csv            Findings for the tracker.
        json\<section>.json     One file per section (Clixml fallback if JSON drops data).
        nps-discovery.json      Combined best-effort copy.
        raw\                    redacted NPS config (only with -ReadNpsConfig), netsh output.

    Server 2012 R2 safe (PowerShell 4.0). Nothing here needs WMF 5.1.

.PARAMETER OutputPath
    Parent folder for the timestamped output directory. Defaults to the desktop.

.PARAMETER ReadNpsConfig
    Export and parse the NPS configuration (RADIUS clients, policies, NAP objects). See above.

.PARAMETER LogDays
    Days of NPS accounting logs and Security log events (6272/6273) to sample. Default 7.

.EXAMPLE
    .\Invoke-NpsDiscovery.ps1 -LogDays 14

.NOTES
    Version : 2.0.0 (Migration toolkit companion; standalone, no Lib dependency)
    Parse-checked only. Not run against a live NPS at time of writing. The XML parsing of the
    netsh export is generic on purpose (it does not assume container names), so compare the
    parsed output to raw\nps-config-nosecrets.xml on the first run.
    NAP was deprecated in Server 2012 R2 and removed in Server 2016. Anything NAP-specific
    has no destination equivalent on a 2016 or later target.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Output'),
    [switch]$ReadNpsConfig,
    [int]$LogDays = 7
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

#region ---------------------------------------------------------------- Framework

$script:Data     = [ordered]@{}
$script:Ledger   = New-Object System.Collections.ArrayList
$script:Findings = New-Object System.Collections.ArrayList
$script:Identity = $null
$script:JsonDir  = $null
$script:RawDir   = $null

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Item,
        [string]$Detail,
        [ValidateSet('Blocker','High','Medium','Low','Info')][string]$Severity = 'Medium',
        [string]$Action
    )
    [void]$script:Findings.Add([PSCustomObject]@{
        Severity = $Severity; Area = $Area; Item = $Item; Detail = $Detail; Action = $Action })
}

function Save-Raw {
    param([string]$Name, $Lines)
    try { $Lines | Out-File -LiteralPath (Join-Path $script:RawDir $Name) -Encoding UTF8 } catch { }
}

function Save-Json {
    param([string]$Name, $Object)
    if ($null -eq $Object) { return }
    $p = Join-Path $script:JsonDir "$Name.json"
    $ok = $false
    try {
        ConvertTo-Json -InputObject $Object -Depth 6 | Out-File -LiteralPath $p -Encoding UTF8
        if ((Get-Item -LiteralPath $p).Length -gt 4) { $ok = $true }
    } catch { }
    if (-not $ok) {
        try { Export-Clixml -InputObject $Object -LiteralPath (Join-Path $script:JsonDir "$Name.clixml") } catch { }
    }
}

function Invoke-Section {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][scriptblock]$Body,
        [scriptblock]$Precondition = { $true },
        [string]$SkipReason = 'Not applicable to this server'
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $status = 'Collected'; $detail = ''
    try {
        if (-not (& $Precondition)) {
            $status = 'Skipped'; $detail = $SkipReason
            $script:Data[$Key] = $null
        }
        else {
            Write-Host ("  [*] {0}" -f $Name) -ForegroundColor Gray
            $result = & $Body
            $script:Data[$Key] = $result
            if ($null -eq $result -or ($result -is [array] -and $result.Count -eq 0)) {
                $status = 'Empty'; $detail = 'Section ran, returned nothing'
            }
            else { Save-Json -Name $Key -Object $result }
        }
    }
    catch {
        $status = 'Failed'; $detail = $_.Exception.Message
        $script:Data[$Key] = $null
        Write-Host ("  [!] {0} -- {1}" -f $Name, $detail) -ForegroundColor Yellow
    }
    $sw.Stop()
    [void]$script:Ledger.Add([PSCustomObject]@{
        Section = $Name; Key = $Key; Status = $status
        Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = $detail })
}

function Test-HostReference {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    foreach ($token in $script:Identity.AllTokens) {
        if ([string]::IsNullOrWhiteSpace($token)) { continue }
        if ($Text -match [regex]::Escape($token)) { return $token }
    }
    return $null
}

function Get-NpsChildren {
    # The netsh nps export XML nests objects as <Name><Properties/><Children/></Name>.
    param($Node)
    if (-not $Node) { return @() }
    $c = $Node.ChildNodes | Where-Object { $_.LocalName -eq 'Children' } | Select-Object -First 1
    if (-not $c) { return @() }
    @($c.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })
}

function Get-NpsProps {
    param($Node)
    $h = [ordered]@{}
    $p = $Node.ChildNodes | Where-Object { $_.LocalName -eq 'Properties' } | Select-Object -First 1
    if (-not $p) { return $h }
    foreach ($e in $p.ChildNodes) {
        if ($e.NodeType -ne 'Element') { continue }
        if ($e.LocalName -match 'Secret|Password|PSK|Key') { $h[$e.LocalName] = '<omitted>' }
        else { $h[$e.LocalName] = $e.InnerText }
    }
    $h
}

#endregion

#region ---------------------------------------------------------------- Startup

if (-not (Test-Elevated)) {
    Write-Error 'Run this in an elevated PowerShell session.'
    return
}

$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$outDir = Join-Path $OutputPath ("{0}-NPS-Discovery-{1}" -f $env:COMPUTERNAME, $stamp)
$script:RawDir  = Join-Path $outDir 'raw'
$script:JsonDir = Join-Path $outDir 'json'
New-Item -ItemType Directory -Path $script:RawDir  -Force | Out-Null
New-Item -ItemType Directory -Path $script:JsonDir -Force | Out-Null

Start-Transcript -Path (Join-Path $outDir 'transcript.log') -Force | Out-Null

Write-Host ''
Write-Host 'NPS / NAP Discovery v2.0.0 - read only' -ForegroundColor Cyan
Write-Host ("Host       : {0}" -f $env:COMPUTERNAME)
Write-Host ("PowerShell : {0}" -f $PSVersionTable.PSVersion.ToString())
Write-Host ("Output     : {0}" -f $outDir)
Write-Host ''

$cs   = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$ips  = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
          Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object -ExpandProperty IPAddress)
$fqdn = $env:COMPUTERNAME
if ($cs.Domain -and $cs.Domain -ne 'WORKGROUP') { $fqdn = "$env:COMPUTERNAME.$($cs.Domain)" }
$aliases = @()
try {
    $aliasRaw = & netdom.exe computername $env:COMPUTERNAME /enum 2>$null
    $aliases  = @($aliasRaw | Where-Object { $_ -match '^\s*[A-Za-z0-9][A-Za-z0-9\-]*(\.[A-Za-z0-9\-]+)+\s*$' } | ForEach-Object { $_.Trim() })
} catch { }

$script:Identity = [PSCustomObject]@{
    NetBIOS = $env:COMPUTERNAME; FQDN = $fqdn; Domain = $cs.Domain; IPv4 = $ips; Aliases = $aliases
    AllTokens = @($env:COMPUTERNAME, $fqdn) + $ips + $aliases | Select-Object -Unique
}
$script:Data['Identity'] = $script:Identity

$npsPresent = [bool](Get-Service -Name 'IAS' -ErrorAction SilentlyContinue)

#endregion

#region ---------------------------------------------------------------- Collectors

Write-Host '[ Roles ]' -ForegroundColor Cyan

Invoke-Section -Name 'NPAS, NAP and related role services' -Key 'Roles' -Body {
    Import-Module ServerManager -ErrorAction Stop
    $feat = @(Get-WindowsFeature | Where-Object {
        $_.Installed -and ($_.Name -like 'NPAS*' -or $_.Name -in 'RemoteAccess', 'DirectAccess-VPN', 'Routing', 'DHCP')
    } | Select-Object Name, DisplayName)
    $svc = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -in 'IAS', 'RemoteAccess', 'napagent', 'DHCPServer' } |
             Select-Object Name, State, StartMode, StartName)

    if (@($feat | Where-Object { $_.Name -like 'NPAS*' }).Count -gt 0) {
        $napEvidence = (@($feat | Where-Object { $_.Name -in 'NPAS-Health', 'DHCP' }).Count -gt 0) -or
                       (@($svc | Where-Object { $_.Name -eq 'RemoteAccess' -and $_.State -eq 'Running' }).Count -gt 0)
        $sev = 'Info'; if ($napEvidence) { $sev = 'High' }
        Add-Finding -Area 'NAP' -Severity $sev -Item 'Network Policy and Access Services installed' `
            -Detail ('NAP was deprecated in Server 2012 R2 and removed in Server 2016. NPS (RADIUS) continues on later versions. NAP enforcement points on this host (HRA, DHCP role, running RRAS): {0}.' -f $(if ($napEvidence) { 'present' } else { 'none found' })) `
            -Action 'The NPAS role group is not evidence that NAP is in use. Health policy and validator objects are only visible with -ReadNpsConfig. If any exist, they have no destination equivalent.'
    }
    if (@($feat | Where-Object { $_.Name -eq 'NPAS-Health' }).Count -gt 0) {
        Add-Finding -Area 'NAP' -Severity 'High' -Item 'Health Registration Authority installed' `
            -Detail 'HRA supports NAP IPsec enforcement.' -Action 'If NAP IPsec enforcement is live, it ends with this server. Confirm nothing depends on it.'
    }
    if (@($feat | Where-Object { $_.Name -eq 'DHCP' }).Count -gt 0) {
        Add-Finding -Area 'NAP' -Severity 'Medium' -Item 'DHCP role present on the NPS host' `
            -Detail 'NAP DHCP enforcement is configured per scope (Network Access Protection tab). This script does not read it.' `
            -Action 'Open DHCP scope properties and check each scope manually. Record the result in the intake.'
    }
    foreach ($s in $svc) {
        if ($s.Name -eq 'RemoteAccess' -and $s.State -eq 'Running') {
            Add-Finding -Area 'RRAS' -Severity 'High' -Item 'Routing and Remote Access service is running' `
                -Detail 'VPN or routing on this host may authenticate against this NPS.' `
                -Action 'Collect the RRAS configuration separately (netsh ras show config, netsh routing dump). Not covered by this script.'
        }
        if ($s.Name -eq 'napagent' -and $s.State -eq 'Running') {
            Add-Finding -Area 'NAP' -Severity 'Low' -Item 'NAP Agent service is running on the server' `
                -Detail 'This is the client-side agent.' -Action 'Confirm why. Not carried to a 2016 or later target.'
        }
    }
    [PSCustomObject]@{ Features = $feat; Services = $svc }
}

Write-Host '[ NPS configuration ]' -ForegroundColor Cyan

Invoke-Section -Name 'NPS configuration (temporary export, redacted copy)' -Key 'NpsConfig' `
    -Precondition { $npsPresent -and $ReadNpsConfig } -SkipReason 'ReadNpsConfig not specified, or NPS not installed' -Body {

    $tmpFile = Join-Path (Join-Path $env:SystemRoot 'Temp') ("nps-{0}.xml" -f ([guid]::NewGuid().ToString('N')))
    $redactedFile = Join-Path $script:RawDir 'nps-config-redacted.xml'
    $x = $null
    try {
        $argStr = 'nps export filename="' + $tmpFile + '" exportPSK=YES'
        Start-Process -FilePath 'netsh.exe' -ArgumentList $argStr -Wait -NoNewWindow `
            -RedirectStandardOutput (Join-Path $script:RawDir 'netsh-nps-export.txt') `
            -RedirectStandardError  (Join-Path $script:RawDir 'netsh-nps-export.err.txt')
        if (-not (Test-Path -LiteralPath $tmpFile)) { throw 'netsh nps export produced no file. See raw\netsh-nps-export*.txt.' }
        [xml]$x = Get-Content -LiteralPath $tmpFile -Raw -Encoding UTF8
    }
    finally {
        if (Test-Path -LiteralPath $tmpFile) {
            try { $len = (Get-Item -LiteralPath $tmpFile).Length; [IO.File]::WriteAllBytes($tmpFile, (New-Object byte[] $len)) } catch { }
            Remove-Item -LiteralPath $tmpFile -Force -ErrorAction SilentlyContinue
        }
    }

    # Redact in memory. Anything whose element name looks like a secret is blanked.
    $secretNodes = @($x.GetElementsByTagName('*') | Where-Object { $_.LocalName -match 'Secret|Password|PSK|SharedKey' })
    foreach ($sn in $secretNodes) { $sn.InnerText = '<redacted>' }
    $x.Save($redactedFile)

    $svcNode = $x.SelectSingleNode("//*[local-name()='Microsoft_Internet_Authentication_Service']")
    if (-not $svcNode) { throw 'Export parsed but the expected service node was not found. Read raw\nps-config-redacted.xml.' }

    $containers = @()
    $clients = @()
    foreach ($c in (Get-NpsChildren $svcNode)) {
        $items = @()
        foreach ($i in (Get-NpsChildren $c)) {
            $props = Get-NpsProps $i
            $items += [PSCustomObject]@{ Name = $i.LocalName; Properties = $props }

            if ($c.LocalName -match 'Client') {
                $addr = $null
                foreach ($k in $props.Keys) { if ($k -match 'IP|Address') { $addr = $props[$k]; break } }
                $clients += [PSCustomObject]@{ Name = $i.LocalName; Address = $addr; Properties = $props }
                Add-Finding -Area 'RADIUS client' -Severity 'High' -Item ("{0} ({1})" -f $i.LocalName, $addr) `
                    -Detail 'This device holds this server as its RADIUS server (address and shared secret).' `
                    -Action 'Repoint on the device or carry the address forward. Not discoverable from anywhere but here and the device.'
            }
        }
        $containers += [PSCustomObject]@{ Container = $c.LocalName; ItemCount = $items.Count; Items = $items }

        if ($c.LocalName -match 'Health|SHV|NAP|Remediation' -and $items.Count -gt 0) {
            Add-Finding -Area 'NAP' -Severity 'High' -Item ("{0}: {1} object(s) configured" -f $c.LocalName, $items.Count) `
                -Detail 'NAP-specific configuration exists in the NPS export.' `
                -Action 'No destination equivalent. Establish whether any of it is enforced, tell the client what ends, and do not carry it.'
        }
    }
    # RADIUS clients live under Protocols\Microsoft_Radius_Protocol\Clients, not at the top level.
    foreach ($cn in @($x.SelectNodes("//*[local-name()='Clients']/*[local-name()='Children']/*"))) {
        $props = Get-NpsProps $cn
        $addr = $props['IP_Address']
        $clients += [PSCustomObject]@{ Name = $cn.LocalName; Address = $addr; Properties = $props }
        Add-Finding -Area 'RADIUS client' -Severity 'High' -Item ("{0} ({1})" -f $cn.LocalName, $addr) `
            -Detail 'This device holds this server as its RADIUS server (address and shared secret).' `
            -Action 'Repoint on the device or carry the address forward. Not discoverable from anywhere but here and the device.'
    }
    $dupes = @($clients | Group-Object Address | Where-Object { $_.Count -gt 1 })
    foreach ($dg in $dupes) {
        Add-Finding -Area 'RADIUS client' -Severity 'Low' -Item ("Duplicate client address {0}" -f $dg.Name) `
            -Detail (($dg.Group | ForEach-Object { $_.Name }) -join '; ') -Action 'Two entries for one address. Decide which secret is live before importing.'
    }

    # Network policies paired with their profiles (same element name), EAP type decoded from msNPAllowedEapType.
    $profiles = @{}
    foreach ($pn in @($x.SelectNodes("//*[local-name()='RadiusProfiles']/*[local-name()='Children']/*"))) { $profiles[$pn.LocalName] = Get-NpsProps $pn }
    $policies = @()
    foreach ($pn in @($x.SelectNodes("//*[local-name()='NetworkPolicy']/*[local-name()='Children']/*"))) {
        $pp = Get-NpsProps $pn
        $prof = $profiles[$pn.LocalName]
        $eap = $null; $eapName = ''
        if ($prof -and $prof['msNPAllowedEapType'] -and ([string]$prof['msNPAllowedEapType']).Length -ge 2) {
            $eap = [Convert]::ToInt32(([string]$prof['msNPAllowedEapType']).Substring(0, 2), 16)
            if ($eap -eq 13) { $eapName = 'EAP-TLS' } elseif ($eap -eq 25) { $eapName = 'PEAP' } elseif ($eap -eq 26) { $eapName = 'EAP-MSCHAPv2' } elseif ($eap -gt 0) { $eapName = "EAP type $eap" }
        }
        $policies += [PSCustomObject]@{
            Name = $pn.LocalName; Sequence = $pp['msNPSequence']; Enabled = $pp['Policy_Enabled']
            Constraint = $pp['msNPConstraint']; EapType = $eap; EapName = $eapName
            QuarantineState = $(if ($prof) { $prof['msQuarantineState'] } else { $null })
        }
    }
    Add-Finding -Area 'NPS config' -Severity 'Info' -Item 'Configuration read through a temporary export that contained secrets' `
        -Detail 'The temporary file was overwritten and deleted. raw\nps-config-redacted.xml has secrets blanked and cannot be imported.' `
        -Action 'At migration time run netsh nps export filename=<path> exportPSK=YES on the source, import on the destination, and delete the file. It holds clear-text secrets.'

    [PSCustomObject]@{ RedactedFile = $redactedFile; Containers = $containers; RadiusClients = $clients; NetworkPolicies = @($policies | Sort-Object { [int]$_.Sequence }) }
}

Invoke-Section -Name 'NPS registration in Active Directory' -Key 'AdRegistration' `
    -Precondition { $npsPresent -and $cs.PartOfDomain } -SkipReason 'NPS absent or host not domain joined' -Body {
    $s = New-Object System.DirectoryServices.DirectorySearcher([ADSI]'', "(&(objectClass=computer)(sAMAccountName=$env:COMPUTERNAME`$))", @('memberof'))
    $r = $s.FindOne()
    $groups = @()
    if ($r) { $groups = @($r.Properties['memberof'] | ForEach-Object { [string]$_ }) }
    $registered = [bool]($groups | Where-Object { $_ -match 'CN=RAS and IAS Servers' })
    if ($registered) {
        Add-Finding -Area 'NPS' -Severity 'Info' -Item 'Computer account is in RAS and IAS Servers' `
            -Detail 'NPS is registered in AD, so it can read user dial-in properties.' `
            -Action 'Register the destination NPS (netsh nps add registeredserver) or add it to the group before it authenticates anyone.'
    }
    [PSCustomObject]@{ RegisteredInAD = $registered; MemberOf = $groups }
}

Write-Host '[ Observed usage ]' -ForegroundColor Cyan

Invoke-Section -Name 'NPS accounting log sample' -Key 'NpsLogs' -Precondition { $npsPresent } -SkipReason 'NPS not installed' -Body {
    $dir = Join-Path $env:SystemRoot 'System32\LogFiles'
    $cut = (Get-Date).AddDays(-$LogDays)
    $files = @(Get-ChildItem -LiteralPath $dir -Filter 'IN*.log' -File -ErrorAction SilentlyContinue |
               Where-Object { $_.LastWriteTime -gt $cut } | Sort-Object LastWriteTime -Descending | Select-Object -First 14)
    if ($files.Count -eq 0) {
        return [PSCustomObject]@{ Note = "No IN*.log files modified in the last $LogDays days under $dir. Logging may be to SQL, a different folder, or disabled." }
    }
    $byClient = @{}; $byType = @{}; $byPolicy = @{}; $byReason = @{}; $byEap = @{}
    $legacyLines = 0; $dtsEvents = 0; $unparsedFiles = 0
    $typeNames = @{ '1' = 'Access-Request'; '2' = 'Access-Accept'; '3' = 'Access-Reject'; '4' = 'Accounting-Request'; '5' = 'Accounting-Response'; '11' = 'Access-Challenge' }
    foreach ($f in $files) {
        $before = $legacyLines + $dtsEvents
        foreach ($line in (Get-Content -LiteralPath $f.FullName -TotalCount 200000 -ErrorAction SilentlyContinue)) {
            if ($line -match '^(\d{1,3}(\.\d{1,3}){3}),') {
                $k = $Matches[1]; $byClient[$k] = 1 + [int]$byClient[$k]; $legacyLines++
            }
            elseif ($line -match '<Event>') {
                # DTS XML format: one <Event> per line.
                $dtsEvents++
                $m = [regex]::Match($line, '<Client-IP-Address[^>]*>([^<]+)<')
                if ($m.Success) { $k = $m.Groups[1].Value; $byClient[$k] = 1 + [int]$byClient[$k] }
                $m = [regex]::Match($line, '<Packet-Type[^>]*>([^<]+)<')
                $pt = $null
                if ($m.Success) { $t = $m.Groups[1].Value; $pt = $t; if ($typeNames.ContainsKey($t)) { $t = $typeNames[$t] }; $byType[$t] = 1 + [int]$byType[$t] }
                if ($pt -eq '3') {
                    $m2 = [regex]::Match($line, '<Reason-Code[^>]*>([^<]+)<')
                    if ($m2.Success) { $k = $m2.Groups[1].Value; $byReason[$k] = 1 + [int]$byReason[$k] }
                }
                $m3 = [regex]::Match($line, '<EAP-Friendly-Name[^>]*>([^<]+)<')
                if ($m3.Success) { $k = $m3.Groups[1].Value; $byEap[$k] = 1 + [int]$byEap[$k] }
                $m = [regex]::Match($line, '<NP-Policy-Name[^>]*>([^<]+)<')
                if ($m.Success) { $k = $m.Groups[1].Value; $byPolicy[$k] = 1 + [int]$byPolicy[$k] }
            }
        }
        if (($legacyLines + $dtsEvents) -eq $before) { $unparsedFiles++ }
    }
    $total = $legacyLines + $dtsEvents
    if ($total -eq 0) {
        Add-Finding -Area 'NPS usage' -Severity 'Info' -Item 'NPS log files exist but contain no request lines' `
            -Detail "$($files.Count) IN*.log file(s) modified in the last $LogDays days, none with parseable requests." `
            -Action 'Likely service start and stop records only. Unconfirmed: depends on what NPS is configured to log.'
    }
    else {
        Add-Finding -Area 'NPS usage' -Severity 'High' -Item "$total request record(s) in the last $LogDays days" `
            -Detail ('Clients: ' + ((@($byClient.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Key) ($($_.Value))" })) -join '; ')) `
            -Action 'NPS is in use. Every client address listed here needs a repoint or an address carry-over plan.'
    }
    [PSCustomObject]@{
        LogDirectory = $dir; FilesRead = $files.Count; FilesWithNoParsedLines = $unparsedFiles
        LegacyFormatLines = $legacyLines; DtsXmlEvents = $dtsEvents
        RequestsByClient = @($byClient.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [PSCustomObject]@{ Client = $_.Key; Requests = $_.Value } })
        ByPacketType     = @($byType.GetEnumerator()   | Sort-Object Value -Descending | ForEach-Object { [PSCustomObject]@{ Type = $_.Key; Count = $_.Value } })
        RejectsByReasonCode = @($byReason.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [PSCustomObject]@{ ReasonCode = $_.Key; Count = $_.Value } })
        ByEapType        = @($byEap.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [PSCustomObject]@{ EapType = $_.Key; Count = $_.Value } })
        ByPolicy         = @($byPolicy.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { [PSCustomObject]@{ Policy = $_.Key; Count = $_.Value } })
    }
}

Invoke-Section -Name 'NPS authentication events (Security 6272 and 6273)' -Key 'NpsEvents' `
    -Precondition { $npsPresent } -SkipReason 'NPS not installed' -Body {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 6272, 6273; StartTime = (Get-Date).AddDays(-$LogDays) } `
            -MaxEvents 5000 -ErrorAction SilentlyContinue)
    if ($ev.Count -eq 0) {
        return [PSCustomObject]@{ Note = "No 6272 or 6273 events in $LogDays days. Either nothing authenticates here, or NPS auditing is off." }
    }
    $rows = foreach ($e in $ev) {
        $m = [string]$e.Message
        $nas = [regex]::Match($m, 'NAS IPv4 Address:\s+(\S+)').Groups[1].Value
        $pol = [regex]::Match($m, 'Network Policy Name:\s+(.+?)\r?\n').Groups[1].Value.Trim()
        $cli = [regex]::Match($m, 'Client Friendly Name:\s+(.+?)\r?\n').Groups[1].Value.Trim()
        [PSCustomObject]@{ Id = $e.Id; Nas = $nas; Policy = $pol; Client = $cli }
    }
    $granted = @($rows | Where-Object Id -eq 6272).Count
    $denied  = @($rows | Where-Object Id -eq 6273).Count
    if ($denied -gt 0) {
        Add-Finding -Area 'NPS usage' -Severity 'Info' -Item "$denied denied authentication(s) in the sample" `
            -Detail "$granted granted." -Action 'Baseline before the move, so existing failures are not blamed on the migration.'
    }
    [PSCustomObject]@{
        SampleSize = $ev.Count; Granted = $granted; Denied = $denied
        ByNasAddress = @($rows | Group-Object Nas | Sort-Object Count -Descending | Select-Object @{ n = 'Nas'; e = { $_.Name } }, Count)
        ByPolicy     = @($rows | Group-Object Policy | Sort-Object Count -Descending | Select-Object @{ n = 'Policy'; e = { $_.Name } }, Count)
    }
}

Invoke-Section -Name 'Machine certificates with private keys (EAP candidates)' -Key 'Certs' -Body {
    $now = Get-Date
    Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey } | ForEach-Object {
        $eku0 = (($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }) -join ', ')
        if ($_.NotAfter -lt $now -and $eku0 -match 'Server Authentication') {
            Add-Finding -Area 'Certificates' -Severity 'Medium' -Item ("Expired server-authentication certificate: {0}" -f $_.Subject) `
                -Detail ("Expired {0:yyyy-MM-dd}. Issuer: {1}. Thumbprint {2}." -f $_.NotAfter, $_.Issuer, $_.Thumbprint) `
                -Action 'If this was the PEAP or EAP-TLS server certificate, certificate-based RADIUS authentication on this host has been failing since it expired. Check which certificate the NPS EAP profiles select.'
        }
        $san = ($_.Extensions | Where-Object { $_.Oid.FriendlyName -eq 'Subject Alternative Name' } |
                ForEach-Object { $_.Format($false) }) -join '; '
        [PSCustomObject]@{
            Subject = $_.Subject; Issuer = $_.Issuer; NotAfter = $_.NotAfter
            DaysRemaining = [math]::Round(($_.NotAfter - $now).TotalDays); Thumbprint = $_.Thumbprint
            EKU = (($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }) -join ', ')
            SAN = $san; NamesThisServer = (Test-HostReference -Text ($_.Subject + ' ' + $san))
        }
    }
}

#endregion

#region ---------------------------------------------------------------- Reporting

Write-Host ''
Write-Host '[ Writing output ]' -ForegroundColor Cyan

$script:Data['CollectionLedger'] = $script:Ledger
$script:Data['Findings'] = $script:Findings
$script:Data['Meta'] = [PSCustomObject]@{
    ScriptVersion = '2.0.0'; KitVersion = '2.0.0'; CollectedAt = (Get-Date).ToString('o'); CollectedBy = "$env:USERDOMAIN\$env:USERNAME"; LogDays = $LogDays
}
Save-Json -Name 'Findings' -Object $script:Findings
Save-Json -Name 'CollectionLedger' -Object $script:Ledger
try { ConvertTo-Json -InputObject $script:Data -Depth 6 | Out-File (Join-Path $outDir 'nps-discovery.json') -Encoding UTF8 } catch { }
$script:Findings | Export-Csv (Join-Path $outDir 'findings.csv') -NoTypeInformation -Encoding UTF8

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# NPS / NAP discovery ledger - $env:COMPUTERNAME")
[void]$md.AppendLine('')
[void]$md.AppendLine('Read first. Failed or Skipped is a gap in the data, not an absence in the environment.')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Section | Status | Seconds | Detail |')
[void]$md.AppendLine('|---|---|---|---|')
foreach ($l in $script:Ledger) { [void]$md.AppendLine("| $($l.Section) | $($l.Status) | $($l.Seconds) | $($l.Detail) |") }
$md.ToString() | Out-File (Join-Path $outDir 'LEDGER.md') -Encoding UTF8

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# NPS / NAP report - $env:COMPUTERNAME")
[void]$md.AppendLine('')
[void]$md.AppendLine("Collected $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERDOMAIN\$env:USERNAME. Log window: $LogDays days.")
[void]$md.AppendLine('')
$cfg = $script:Data['NpsConfig']
if ($cfg) {
    [void]$md.AppendLine('## RADIUS clients configured')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Name | Address |')
    [void]$md.AppendLine('|---|---|')
    foreach ($c in $cfg.RadiusClients) { [void]$md.AppendLine("| $($c.Name) | $($c.Address) |") }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## Network policies (processing order)')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Order | Policy | Enabled | EAP | Constraint |')
    [void]$md.AppendLine('|---|---|---|---|---|')
    foreach ($pol in $cfg.NetworkPolicies) { [void]$md.AppendLine("| $($pol.Sequence) | $($pol.Name) | $($pol.Enabled) | $($pol.EapName) | $($pol.Constraint) |") }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## NPS configuration containers')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Container | Objects |')
    [void]$md.AppendLine('|---|---|')
    foreach ($c in $cfg.Containers) { [void]$md.AppendLine("| $($c.Container) | $($c.ItemCount) |") }
    [void]$md.AppendLine('')
}
$lg = $script:Data['NpsLogs']
if ($lg -and $lg.FilesRead) {
    [void]$md.AppendLine('## Observed requests (NPS accounting logs)')
    [void]$md.AppendLine('')
    [void]$md.AppendLine("Files read: $($lg.FilesRead). Legacy-format lines: $($lg.LegacyFormatLines). DTS XML events: $($lg.DtsXmlEvents).")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Client | Requests |')
    [void]$md.AppendLine('|---|---|')
    foreach ($c in $lg.RequestsByClient) { [void]$md.AppendLine("| $($c.Client) | $($c.Requests) |") }
    [void]$md.AppendLine('')
}
$ev = $script:Data['NpsEvents']
if ($ev -and $ev.SampleSize) {
    [void]$md.AppendLine('## Observed authentication (Security log sample)')
    [void]$md.AppendLine('')
    [void]$md.AppendLine("Sample $($ev.SampleSize) events: $($ev.Granted) granted, $($ev.Denied) denied.")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| NAS address | Events |')
    [void]$md.AppendLine('|---|---|')
    foreach ($n in $ev.ByNasAddress) { [void]$md.AppendLine("| $($n.Nas) | $($n.Count) |") }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Network policy | Events |')
    [void]$md.AppendLine('|---|---|')
    foreach ($n in $ev.ByPolicy) { [void]$md.AppendLine("| $($n.Policy) | $($n.Count) |") }
    [void]$md.AppendLine('')
}
[void]$md.AppendLine('## Findings')
[void]$md.AppendLine('')
foreach ($sev in 'Blocker', 'High', 'Medium', 'Low', 'Info') {
    $rows = @($script:Findings | Where-Object Severity -eq $sev)
    if ($rows.Count -eq 0) { continue }
    [void]$md.AppendLine("### $sev ($($rows.Count))")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Area | Item | Detail | Action |')
    [void]$md.AppendLine('|---|---|---|---|')
    foreach ($f in $rows) {
        $d = ([string]$f.Detail) -replace '\|', '/' -replace '\r?\n', ' '
        $i = ([string]$f.Item) -replace '\|', '/'
        [void]$md.AppendLine("| $($f.Area) | $i | $d | $($f.Action) |")
    }
    [void]$md.AppendLine('')
}
[void]$md.AppendLine('## Not visible from the server')
[void]$md.AppendLine('')
foreach ($i in @('Every RADIUS client device (firewall, switch, wireless controller, VPN concentrator) and the secret it holds',
    'NAP enforcement points: DHCP scope NAP settings, VPN, 802.1X, IPsec (HRA)',
    'Wireless or wired 802.1X profiles on workstations that name this server or its certificate',
    'Which CA issued the NPS server certificate, and which client certificates EAP-TLS depends on (see CA discovery)',
    'RRAS configuration if VPN uses this host')) { [void]$md.AppendLine("- [ ] $i") }
$md.ToString() | Out-File (Join-Path $outDir 'NPS-REPORT.md') -Encoding UTF8

Stop-Transcript | Out-Null

Write-Host ''
Write-Host 'NPS / NAP discovery complete.' -ForegroundColor Green
Write-Host ("Output   : {0}" -f $outDir)
Write-Host ("Sections : {0} collected, {1} skipped, {2} failed, {3} empty" -f
    @($script:Ledger | Where-Object Status -eq 'Collected').Count, @($script:Ledger | Where-Object Status -eq 'Skipped').Count,
    @($script:Ledger | Where-Object Status -eq 'Failed').Count, @($script:Ledger | Where-Object Status -eq 'Empty').Count)
Write-Host ("Findings : {0} ({1} high)" -f $script:Findings.Count, @($script:Findings | Where-Object Severity -eq 'High').Count)
Write-Host ''
Write-Host 'Zip the whole folder. Read LEDGER.md first, then NPS-REPORT.md.' -ForegroundColor Cyan

#endregion
