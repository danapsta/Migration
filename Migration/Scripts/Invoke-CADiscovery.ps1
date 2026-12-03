#Requires -Version 4.0
<#
.SYNOPSIS
    Read-only discovery of an Active Directory Certificate Services host ahead of a CA
    migration. Companion to Invoke-ServerDiscovery.ps1, which does not collect any CA data.

.DESCRIPTION
    Run this ON the CA host (the source), elevated, after Invoke-ServerDiscovery.ps1.
    It makes no changes outside its own output folder. Every section is recorded in a
    ledger so a failed or skipped section is visible rather than silently missing.

    Output folder:
        LEDGER.md               Section status. Read first.
        CA-REPORT.md            Findings by severity plus the CA summary.
        findings.csv            Findings for the tracker.
        json\<section>.json     One file per section (or .clixml if JSON serialization
                                dropped the data). A single large JSON was avoided on purpose.
        ca-discovery.json       Combined best effort copy of every section.
        raw\                    certutil output, registry export, CRL dumps, CA public certs.
        transcript.log

    PowerShell 4.0 safe. No LocalAccounts, no classes, no Get-ItemPropertyValue.

.PARAMETER OutputPath
    Parent folder for the timestamped output directory. Defaults to the desktop.

.PARAMETER IncludeIssuedSummary
    Query the CA database through certutil -view for counts by disposition, issued
    certificates by template, and certificates expiring inside ExpiryWindowDays.
    Read-only but can be slow on a large database. Run off hours.

.PARAMETER TestUrls
    Run certutil -verify -urlfetch against each CA certificate. Makes outbound HTTP and
    LDAP fetches from this server to test every published CDP and AIA location.

.PARAMETER ExpiryWindowDays
    Window for "expiring soon" checks. Default 90.

.EXAMPLE
    .\Invoke-CADiscovery.ps1 -IncludeIssuedSummary -TestUrls

.NOTES
    Version   : 2.0.0 (Migration toolkit companion; standalone, no Lib dependency)
    Untested against a live CA at time of writing. Read LEDGER.md before trusting any
    section, and compare the raw\ certutil output against the parsed values.
    Not collected, by design: the CA private key, the CA database contents, passwords.
    The key and database backup is a separate, deliberate step (certutil -backup).
#>

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'Output'),
    [switch]$IncludeIssuedSummary,
    [switch]$TestUrls,
    [int]$ExpiryWindowDays = 90
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

#region ---------------------------------------------------------------- Framework

$script:Data     = [ordered]@{}
$script:Ledger   = New-Object System.Collections.ArrayList
$script:Findings = New-Object System.Collections.ArrayList
$script:Identity = $null
$script:CaName   = $null
$script:CaKey    = $null
$script:CaConfig = $null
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
    # PowerShell 4.0 ConvertTo-Json can silently drop nested data. Write per section, check the
    # file is not empty, and fall back to Clixml so nothing is lost.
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

function Invoke-Certutil {
    param([string[]]$Arguments)
    $o = & certutil.exe @Arguments 2>&1
    @($o | ForEach-Object { [string]$_ })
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

function Get-RegProps {
    param([string]$Path)
    $o = @{}
    if (-not (Test-Path -LiteralPath $Path)) { return $o }
    $p = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $p) { return $o }
    foreach ($n in $p.PSObject.Properties) {
        if ($n.Name -like 'PS*') { continue }
        $o[$n.Name] = $n.Value
    }
    $o
}

function Get-RegTreeFlat {
    param([string]$Path)
    $keys = @(Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue) +
            @(Get-ChildItem -LiteralPath $Path -Recurse -ErrorAction SilentlyContinue)
    foreach ($k in $keys) {
        if (-not $k) { continue }
        foreach ($vn in $k.GetValueNames()) {
            $v = $k.GetValue($vn)
            $kind = $k.GetValueKind($vn).ToString()
            if ($v -is [byte[]]) {
                $disp = (($v | Select-Object -First 64 | ForEach-Object { $_.ToString('x2') }) -join '')
                if ($v.Length -gt 64) { $disp += "...($($v.Length) bytes)" }
            }
            elseif ($v -is [array]) { $disp = ($v -join ' | ') }
            else { $disp = [string]$v }
            $nm = $vn; if (-not $nm) { $nm = '(default)' }
            [PSCustomObject]@{ Key = ($k.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM'); Name = $nm; Kind = $kind; Value = $disp }
        }
    }
}

function ConvertTo-UrlFlagText {
    param([int]$Flags)
    $m = @()
    if ($Flags -band 0x01) { $m += 'Publish here' }
    if ($Flags -band 0x02) { $m += 'Embedded in issued certs' }
    if ($Flags -band 0x04) { $m += 'In FreshestCRL' }
    if ($Flags -band 0x08) { $m += 'Embedded in CRLs' }
    if ($Flags -band 0x20) { $m += 'In OCSP extension' }
    if ($Flags -band 0x40) { $m += 'Publish deltas here' }
    $m -join '; '
}

function ConvertFrom-CaUrlList {
    # CRLPublicationURLs and CACertPublicationURLs are REG_MULTI_SZ, each entry "<flags>:<location>".
    param($Entries, [string]$Kind)
    foreach ($e in @($Entries)) {
        if (-not $e) { continue }
        $s = [string]$e
        $idx = $s.IndexOf(':')
        if ($idx -lt 1) { continue }
        $flags = 0
        if (-not [int]::TryParse($s.Substring(0, $idx), [ref]$flags)) { continue }
        $url = $s.Substring($idx + 1)
        $scheme = 'file'
        if ($url -match '^(?i)(https?|ldap|ftp|file)://') { $scheme = $Matches[1].ToLower() }
        elseif ($url -match '^[A-Za-z]:\\|^\\\\') { $scheme = 'file' }
        $embedded = [bool]($flags -band 0x02)
        $matched = Test-HostReference -Text $url
        $usesToken = ($url -match '%[1-9]')
        $urlHost = $null
        if ($url -match '^(?i)https?://([^/:]+)') { $urlHost = $Matches[1] }

        if ($embedded -and $matched) {
            Add-Finding -Area "$Kind location" -Severity 'High' -Item $url `
                -Detail 'Literal reference to this server, embedded in every certificate this CA has issued.' `
                -Action 'Existing certificates keep this URL for life. The name or address must stay resolvable and serve the CRL and AIA files after cutover (DNS alias or CNAME, plus the files published there).'
        }
        elseif ($embedded -and $scheme -eq 'http' -and $urlHost) {
            Add-Finding -Area "$Kind location" -Severity 'Medium' -Item $url `
                -Detail "Embedded HTTP location on host $urlHost (not this server by name). External dependency." `
                -Action 'Confirm what serves it, who owns it, and that the new CA will publish to it.'
        }
        elseif ($embedded -and $scheme -eq 'ldap' -and $usesToken) {
            if ($Kind -eq 'CDP' -and $url -match '%2') {
                Add-Finding -Area "$Kind location" -Severity 'High' -Item $url `
                    -Detail 'Embedded LDAP CDP keyed on the server NetBIOS name (%2). Every certificate issued so far points at CN=<this host name>,CN=CDP in AD.' `
                    -Action 'A new host with a different name publishes CRLs to a different container. The old objects go stale and revocation checks on every previously issued certificate fail once the last published CRL expires. On the new CA, replace %2 in the LDAP CDP with the old host name as a literal, so it keeps publishing into the existing container.'
            }
            else {
                Add-Finding -Area "$Kind location" -Severity 'Info' -Item $url `
                    -Detail 'Embedded LDAP location built from the CA name or other CA variables.' `
                    -Action 'Unchanged if the CA common name is preserved on the new CA. The existing AIA object is then updated in place.'
            }
        }
        if (($flags -band 0x01) -and $scheme -eq 'file' -and $url -match '^\\\\') {
            Add-Finding -Area "$Kind location" -Severity 'Medium' -Item $url `
                -Detail 'CA publishes to a UNC path (usually a web server). Needs write rights for the CA computer account.' `
                -Action 'Grant the new CA computer account modify rights on that share and folder before cutover.'
        }
        [PSCustomObject]@{
            Kind = $Kind; Flags = $flags; FlagMeaning = (ConvertTo-UrlFlagText -Flags $flags)
            Scheme = $scheme; Location = $url; UsesCaVariables = $usesToken
            HostMatched = $matched; EmbeddedInIssuedCerts = $embedded
        }
    }
}

function Search-Ad {
    param([string]$Base, [string]$Filter, [string[]]$Props, [string]$Scope = 'OneLevel')
    $root = [ADSI]"LDAP://$Base"
    $s = New-Object System.DirectoryServices.DirectorySearcher($root, $Filter, $Props)
    $s.PageSize = 500
    $s.SearchScope = $Scope
    $s.FindAll()
}

function Get-TemplateEnrollers {
    param($DirEntry)
    $enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $auto   = 'a05b8cc2-17bc-4802-a710-e7c15ab866a2'
    $out = @()
    $rules = $null
    try {
        $acl = $DirEntry.ObjectSecurity
        try   { $rules = $acl.GetAccessRules($true, $true, [Security.Principal.NTAccount]) }
        catch { $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) }
    } catch { return @() }
    foreach ($r in $rules) {
        if ([string]$r.AccessControlType -ne 'Allow') { continue }
        $g = [string]$r.ObjectType
        if ((([int]$r.ActiveDirectoryRights -band 0x100) -ne 0) -and ($g -eq $enroll -or $g -eq $auto)) {
            $right = 'AutoEnroll'; if ($g -eq $enroll) { $right = 'Enroll' }
            $out += [PSCustomObject]@{ Principal = [string]$r.IdentityReference; Right = $right }
        }
    }
    $out
}

#endregion

#region ---------------------------------------------------------------- Startup

if (-not (Test-Elevated)) {
    Write-Error 'Run this in an elevated PowerShell session.'
    return
}

$stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$outDir = Join-Path $OutputPath ("{0}-CA-Discovery-{1}" -f $env:COMPUTERNAME, $stamp)
$script:RawDir  = Join-Path $outDir 'raw'
$script:JsonDir = Join-Path $outDir 'json'
New-Item -ItemType Directory -Path $script:RawDir  -Force | Out-Null
New-Item -ItemType Directory -Path $script:JsonDir -Force | Out-Null

Start-Transcript -Path (Join-Path $outDir 'transcript.log') -Force | Out-Null

Write-Host ''
Write-Host 'AD CS Discovery v2.0.0 - read only' -ForegroundColor Cyan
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

# Resolve the active CA from the registry up front so preconditions can use it.
$cfgKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
if (Test-Path -LiteralPath $cfgKey) {
    $active = (Get-ItemProperty -LiteralPath $cfgKey -ErrorAction SilentlyContinue).Active
    if (-not $active) {
        $first = Get-ChildItem -LiteralPath $cfgKey -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($first) { $active = $first.PSChildName }
    }
    if ($active) {
        $script:CaName   = [string]$active
        $script:CaKey    = "$cfgKey\$($script:CaName)"
        $script:CaConfig = "$env:COMPUTERNAME\$($script:CaName)"
    }
}
if ($script:CaName) { Write-Host ("Active CA  : {0}" -f $script:CaName) -ForegroundColor Green }
else { Write-Host 'No CA configuration found in the registry. CA sections will be skipped.' -ForegroundColor Yellow }
Write-Host ''

#endregion

#region ---------------------------------------------------------------- Platform and roles

Write-Host '[ Platform and roles ]' -ForegroundColor Cyan

Invoke-Section -Name 'Operating system and identity' -Key 'Platform' -Body {
    $os = Get-CimInstance Win32_OperatingSystem
    $isDc = ($cs.DomainRole -in 4, 5)
    if ($isDc) {
        Add-Finding -Area 'Platform' -Severity 'High' -Item 'CA is hosted on a domain controller' `
            -Detail 'The CA and AD DS share the host. Renaming, demoting, or replacing the DC moves the CA with it.' `
            -Action 'Decide whether the CA moves with the DC migration or separately. A CA on a DC is not a good end state; plan to land it on a dedicated member server.'
    }
    if ([int]$os.BuildNumber -le 9600) {
        Add-Finding -Area 'Platform' -Severity 'Info' -Item 'Source is Server 2012 R2 or older' `
            -Detail "$($os.Caption) build $($os.BuildNumber)" `
            -Action 'Out of extended support unless ESU is in place. Source-side scripts must run on PowerShell 4.0.'
    }
    [PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME; FQDN = $fqdn; Domain = $cs.Domain
        IsDomainController = $isDc
        OSName = $os.Caption; OSVersion = $os.Version; OSBuild = $os.BuildNumber
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        Manufacturer = $cs.Manufacturer; Model = $cs.Model
        IPv4 = $ips; Aliases = $aliases
        TimeZoneKey = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -ErrorAction SilentlyContinue).TimeZoneKeyName
        PendingReboot = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
    }
}

Invoke-Section -Name 'AD CS role services and related Windows services' -Key 'Roles' -Body {
    Import-Module ServerManager -ErrorAction Stop
    $feat = @(Get-WindowsFeature | Where-Object { $_.Installed -and ($_.Name -like 'ADCS*' -or $_.Name -eq 'Web-Server') } |
              Select-Object Name, DisplayName)
    $svc = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -in 'CertSvc', 'OCSPSvc', 'W3SVC', 'CertPropSvc' } |
             Select-Object Name, State, StartMode, StartName)

    $notes = @{
        'ADCS-Web-Enrollment'  = 'Web Enrollment (CertSrv) is installed. Reinstall and rebind on the destination; check the IIS binding certificate.'
        'ADCS-Enroll-Web-Svc'  = 'Certificate Enrollment Web Service (CES) is installed. Needs its own service account, delegation, and URL repoint.'
        'ADCS-Enroll-Web-Pol'  = 'Certificate Enrollment Policy Web Service (CEP) is installed. Clients may hold the policy URL in GPO or registry.'
        'ADCS-Device-Enrollment' = 'NDES (SCEP) is installed. Network devices and MDM hold the NDES URL and challenge. Separate migration item.'
        'ADCS-Online-Cert'     = 'Online Responder (OCSP) is installed. Export the revocation configuration and update the AIA OCSP URLs.'
    }
    foreach ($f in $feat) {
        if ($notes.ContainsKey($f.Name)) {
            Add-Finding -Area 'Role services' -Severity 'High' -Item $f.DisplayName -Detail $notes[$f.Name] `
                -Action 'Treat as its own workstream with its own rollback.'
        }
    }
    foreach ($s in $svc) {
        if ($s.Name -eq 'CertSvc' -and $s.StartName -and $s.StartName -ne 'LocalSystem') {
            Add-Finding -Area 'Services' -Severity 'High' -Item 'CertSvc runs under a non-default account' `
                -Detail $s.StartName -Action 'Identify why. Replicate the account and rights on the destination.'
        }
    }
    $ndes = Get-RegProps 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP'
    [PSCustomObject]@{ Features = $feat; Services = $svc; NdesRegistry = $ndes }
}

#endregion

#region ---------------------------------------------------------------- CA configuration

Write-Host '[ CA configuration ]' -ForegroundColor Cyan

Invoke-Section -Name 'CA configuration (CertSvc registry)' -Key 'CAConfig' `
    -Precondition { [bool]$script:CaName } `
    -SkipReason 'No CA configured on this host (CertSvc\Configuration has no active CA)' -Body {

    $r   = Get-RegProps $script:CaKey
    $rootCfg = Get-RegProps $cfgKey   # DB paths, last backup and setup state live here, not under the CA key
    $csp = Get-RegProps "$($script:CaKey)\CSP"
    $pol = Get-RegProps "$($script:CaKey)\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"

    # Full registry dump for the record, two ways.
    Get-RegTreeFlat -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc' |
        Export-Csv (Join-Path $script:RawDir 'certsvc-registry-flat.csv') -NoTypeInformation -Encoding UTF8
    & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\CertSvc' (Join-Path $script:RawDir 'certsvc.reg') /y 2>&1 | Out-Null

    $typeMap = @{ 0 = 'Enterprise Root'; 1 = 'Enterprise Subordinate'; 3 = 'Standalone Root'; 4 = 'Standalone Subordinate' }
    $caType = $null
    if ($r.ContainsKey('CAType')) { $caType = [int]$r['CAType'] }
    $typeName = 'Unknown'
    if ($caType -ne $null -and $typeMap.ContainsKey($caType)) { $typeName = $typeMap[$caType] }

    $cdp = @(ConvertFrom-CaUrlList -Entries $r['CRLPublicationURLs']    -Kind 'CDP')
    $aia = @(ConvertFrom-CaUrlList -Entries $r['CACertPublicationURLs'] -Kind 'AIA')

    $hashAlg = $csp['CNGHashAlgorithm']; if (-not $hashAlg) { $hashAlg = $csp['HashAlgorithm'] }
    $provider = [string]$csp['Provider']

    if ($provider -and $provider -notmatch '^Microsoft') {
        Add-Finding -Area 'CA key' -Severity 'Blocker' -Item "Third-party key provider: $provider" `
            -Detail 'The CA signing key is probably held in an HSM or vendor KSP.' `
            -Action 'The key cannot be moved with certutil -backupKey. The destination needs the same HSM or vendor client and access to the key. Resolve before scheduling.'
    }
    elseif ($provider -and $provider -notmatch 'Key Storage Provider') {
        Add-Finding -Area 'CA key' -Severity 'High' -Item "Legacy CryptoAPI provider: $provider" `
            -Detail 'The CA key is in a legacy CSP, not a CNG key storage provider.' `
            -Action 'Plan to convert to the Microsoft Software Key Storage Provider on restore. Test the restore on a throwaway host first.'
    }
    if ($hashAlg -and $hashAlg -match 'SHA1|MD5') {
        Add-Finding -Area 'CA key' -Severity 'High' -Item "Signing hash algorithm: $hashAlg" `
            -Detail 'CA signs with a weak hash.' -Action 'Decide whether to change on the new CA. Existing certificates are unaffected.'
    }
    if ($r['KRACertCount']) {
        Add-Finding -Area 'CA config' -Severity 'High' -Item "Key archival configured ($($r['KRACertCount']) recovery certificate(s))" `
            -Detail 'Archived private keys live in the CA database.' `
            -Action 'The KRA certificates and their keys must be located and backed up. Keys are only recoverable with them.'
    }
    $editFlags = $null
    if ($pol.ContainsKey('EditFlags')) {
        $editFlags = [int]$pol['EditFlags']
        if ($editFlags -ne 0x11014E) {
            $san = (($editFlags -band 0x40000) -ne 0)
            Add-Finding -Area 'CA config' -Severity 'Medium' -Item ("Policy module EditFlags = 0x{0:X}" -f $editFlags) `
                -Detail ("Differs from the common default 0x11014E. SAN attribute flag (0x40000) set: {0}." -f $san) `
                -Action 'EditFlags are not carried by a database restore. Reapply deliberately or drop consciously.'
        }
    }
    if ($r['CAServerName'] -and $r['CAServerName'] -ne $fqdn) {
        Add-Finding -Area 'CA config' -Severity 'Medium' -Item 'CAServerName does not match current FQDN' `
            -Detail ("Registry CAServerName: {0}; host FQDN: {1}" -f $r['CAServerName'], $fqdn) `
            -Action 'Indicates a prior rename or migration. Check AD Enrollment Services objects.'
    }

    $dbBytes = $null; $dbFile = $null; $logCount = $null
    if ($rootCfg['DBDirectory'] -and (Test-Path -LiteralPath $rootCfg['DBDirectory'])) {
        $edb = Get-ChildItem -LiteralPath $rootCfg['DBDirectory'] -Filter *.edb -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($edb) { $dbBytes = $edb.Length; $dbFile = $edb.FullName }
    }
    if ($rootCfg['DBLogDirectory'] -and (Test-Path -LiteralPath $rootCfg['DBLogDirectory'])) {
        $logCount = @(Get-ChildItem -LiteralPath $rootCfg['DBLogDirectory'] -Filter *.log -ErrorAction SilentlyContinue).Count
    }

    $lastBackup = $null
    try {
        $bb = $rootCfg['DBLastFullBackup']
        if ($bb -is [byte[]] -and $bb.Length -ge 8) { $lastBackup = [DateTime]::FromFileTimeUtc([BitConverter]::ToInt64($bb, 0)) }
    } catch { }
    if ($lastBackup -and $lastBackup -lt (Get-Date).AddDays(-90).ToUniversalTime()) {
        Add-Finding -Area 'CA backup' -Severity 'High' -Item ("Last CA full backup recorded: {0:yyyy-MM-dd}" -f $lastBackup) `
            -Detail 'The registry records the last full backup taken through the CA console or certutil -backup. VM snapshots and system state backups are not recorded here.' `
            -Action 'Take a CA backup with the private key (certutil -backup) and prove a restore on a throwaway host before any change. Nothing in discovery proves a restorable CA key exists.'
    }
    elseif (-not $lastBackup) {
        Add-Finding -Area 'CA backup' -Severity 'Medium' -Item 'No CA full backup recorded in the registry' `
            -Detail 'DBLastFullBackup is absent.' -Action 'Take and test a CA backup with the private key before any change.'
    }

    [PSCustomObject]@{
        CAName = $script:CaName; CommonName = $r['CommonName']; CAType = $caType; CATypeName = $typeName
        CAServerName = $r['CAServerName']
        Provider = $provider; ProviderType = $csp['ProviderType']; HashAlgorithm = $hashAlg
        ValidityPeriod = "$($r['ValidityPeriodUnits']) $($r['ValidityPeriod'])"
        CRLPeriod = "$($r['CRLPeriodUnits']) $($r['CRLPeriod'])"
        CRLOverlap = "$($r['CRLOverlapUnits']) $($r['CRLOverlapPeriod'])"
        DeltaCRLPeriod = "$($r['CRLDeltaPeriodUnits']) $($r['CRLDeltaPeriod'])"
        DeltaCRLOverlap = "$($r['CRLDeltaOverlapUnits']) $($r['CRLDeltaOverlapPeriod'])"
        DBDirectory = $rootCfg['DBDirectory']; DBLogDirectory = $rootCfg['DBLogDirectory']
        DBSystemDirectory = $rootCfg['DBSystemDirectory']; DBTempDirectory = $rootCfg['DBTempDirectory']
        DBFile = $dbFile; DBSizeMB = $(if ($dbBytes) { [math]::Round($dbBytes / 1MB, 1) } else { $null }); DBLogFiles = $logCount
        KRACertCount = $r['KRACertCount']; AuditFilter = $r['AuditFilter']
        LastFullBackupUtc = $lastBackup
        DSConfigDN = $r['DSConfigDN']; DSDomainDN = $r['DSDomainDN']
        PolicyEditFlags = $editFlags
        CDP = $cdp; AIA = $aia
    }
}

Invoke-Section -Name 'CA certificates, key provider and chain' -Key 'CaCertificates' `
    -Precondition { [bool]$script:CaName } -SkipReason 'No CA configured' -Body {

    $now = Get-Date
    $result = @()
    $retired = @()

    # The active CA certificate is the unexpired CA certificate with the latest NotAfter.
    # Older generations are normal after renewals and must not be judged like the live one.
    $activeThumb = $null; $best = [datetime]::MinValue
    foreach ($c0 in @(Get-ChildItem Cert:\LocalMachine\My)) {
        $isCa0 = $false
        foreach ($e0 in $c0.Extensions) {
            if ($e0.Oid.Value -eq '2.5.29.19') { try { $isCa0 = [bool]$e0.CertificateAuthority } catch { } }
        }
        if ($isCa0 -and $c0.NotAfter -gt $now -and $c0.NotAfter -gt $best) { $best = $c0.NotAfter; $activeThumb = $c0.Thumbprint }
    }
    $script:ActiveThumb = $activeThumb
    if (-not $activeThumb) {
        Add-Finding -Area 'CA certificate' -Severity 'Blocker' -Item 'No unexpired CA certificate in the machine store' `
            -Detail 'Every CA certificate with a private key here is expired.' -Action 'The CA cannot issue. Resolve before anything else.'
    }

    foreach ($c in @(Get-ChildItem Cert:\LocalMachine\My)) {
        $isCa = $false
        foreach ($e in $c.Extensions) {
            if ($e.Oid.Value -eq '2.5.29.19') { try { $isCa = [bool]$e.CertificateAuthority } catch { } }
        }
        if (-not $isCa) { continue }

        $keyLen = $null
        try { $keyLen = $c.PublicKey.Key.KeySize } catch { }
        $sig = $c.SignatureAlgorithm.FriendlyName
        $days = [math]::Round(($c.NotAfter - $now).TotalDays)

        $cdpExt = $null; $aiaExt = $null
        foreach ($e in $c.Extensions) {
            if ($e.Oid.Value -eq '2.5.29.31') { $cdpExt = $e.Format($false) }
            if ($e.Oid.Value -eq '1.3.6.1.5.5.7.1.1') { $aiaExt = $e.Format($false) }
        }

        # Provider and container from certutil. Exportability cannot be read non-destructively;
        # only an actual certutil -backupKey proves it.
        $cu = Invoke-Certutil @('-v', '-store', 'my', $c.Thumbprint)
        Save-Raw -Name ("ca-store-verbose-{0}.txt" -f $c.Thumbprint) -Lines $cu
        $prov = ($cu | Where-Object { $_ -match '^\s*Provider\s*=' } | Select-Object -First 1)
        $cont = ($cu | Where-Object { $_ -match '^\s*Key Container\s*=' } | Select-Object -First 1)
        $sigTest = [bool]($cu | Where-Object { $_ -match 'Signature test passed' })

        $chainOut = @()
        try {
            $ch = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $ch.ChainPolicy.RevocationMode = 'NoCheck'
            [void]$ch.Build($c)
            foreach ($el in $ch.ChainElements) {
                $chainOut += [PSCustomObject]@{ Subject = $el.Certificate.Subject; NotAfter = $el.Certificate.NotAfter; Thumbprint = $el.Certificate.Thumbprint }
            }
            $chainStatus = @($ch.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() })
        } catch { $chainStatus = @("Chain build failed: $($_.Exception.Message)") }

        try { [IO.File]::WriteAllBytes((Join-Path $script:RawDir ("ca-{0}.cer" -f $c.Thumbprint)), $c.RawData) } catch { }

        $selfSigned = ($c.Subject -eq $c.Issuer)
        $label = $c.Subject
        $isActive = ($c.Thumbprint -eq $activeThumb)

        if ($isActive) {
            if ($days -lt 180) {
                Add-Finding -Area 'CA certificate' -Severity 'Blocker' -Item $label `
                    -Detail "Active CA certificate expires in $days days ($($c.NotAfter))." `
                    -Action 'Renewal is a separate decision with its own CDP/AIA and chain consequences. Settle it before the move, not during cutover.'
            }
            elseif ($days -lt 730) {
                Add-Finding -Area 'CA certificate' -Severity 'High' -Item $label `
                    -Detail "Active CA certificate expires in $days days ($($c.NotAfter))." -Action 'Plan the renewal. Moving the CA and renewing it in the same window doubles the risk.'
            }
            if ($sig -match 'sha1|md5') {
                Add-Finding -Area 'CA certificate' -Severity 'High' -Item $label -Detail "Active CA certificate signature algorithm $sig." `
                    -Action 'Weak signature on the live CA certificate. Decide whether the new CA is a renewal with a new key.'
            }
            if ($keyLen -and $keyLen -lt 2048) {
                Add-Finding -Area 'CA certificate' -Severity 'High' -Item $label -Detail "Active CA certificate key length $keyLen." `
                    -Action 'Below 2048 bits. Decide whether the new CA is a renewal with a new key.'
            }
            if (-not $selfSigned) {
                Add-Finding -Area 'CA certificate' -Severity 'Info' -Item $label `
                    -Detail "Subordinate CA. Issuer: $($c.Issuer)." `
                    -Action 'Parent CA is a dependency for any renewal. Confirm it is reachable (often an offline root) and that its CDP and AIA stay valid.'
            }
        }
        else {
            $retired += ("{0} {1} (NotAfter {2:yyyy-MM-dd}, {3})" -f $c.Thumbprint.Substring(0, 8), $sig, $c.NotAfter, $(if ($days -lt 0) { 'expired' } else { 'older generation, still valid' }))
        }

        $result += [PSCustomObject]@{
            IsActive = $isActive
            Subject = $c.Subject; Issuer = $c.Issuer; SelfSigned = $selfSigned
            Thumbprint = $c.Thumbprint; Serial = $c.SerialNumber
            NotBefore = $c.NotBefore; NotAfter = $c.NotAfter; DaysRemaining = $days
            SignatureAlgorithm = $sig; KeyLength = $keyLen; HasPrivateKey = $c.HasPrivateKey
            Provider = $prov; KeyContainer = $cont; SignatureTestPassed = $sigTest
            CdpExtension = $cdpExt; AiaExtension = $aiaExt
            Chain = $chainOut; ChainStatus = $chainStatus
        }
    }
    if ($retired.Count -gt 0) {
        Add-Finding -Area 'CA certificate' -Severity 'Info' -Item "$($retired.Count) non-current CA certificate generation(s) in the machine store" `
            -Detail ($retired -join '; ') `
            -Action 'Normal after renewals. They matter only for validating certificates issued under them. certutil -backup captures every CA key; confirm the restore test covers all generations.'
    }
    $result
}

Invoke-Section -Name 'certutil CA queries (raw capture)' -Key 'CertutilRaw' `
    -Precondition { [bool]$script:CaName } -SkipReason 'No CA configured' -Body {
    $cfg = $script:CaConfig
    $ping = Invoke-Certutil @('-config', $cfg, '-ping')
    $info = Invoke-Certutil @('-config', $cfg, '-CAInfo')
    $tpl  = Invoke-Certutil @('-config', $cfg, '-CATemplates')
    $mine = Invoke-Certutil @('-store', 'my')
    $subs = Invoke-Certutil @('-store', 'CA')
    Save-Raw -Name 'certutil-ping.txt' -Lines $ping
    Save-Raw -Name 'certutil-cainfo.txt' -Lines $info
    Save-Raw -Name 'certutil-catemplates.txt' -Lines $tpl
    Save-Raw -Name 'certutil-store-my.txt' -Lines $mine
    Save-Raw -Name 'certutil-store-ca.txt' -Lines $subs
    $pingOk = [bool]($ping | Where-Object { $_ -match 'interface is alive|completed successfully' })
    if (-not $pingOk) {
        Add-Finding -Area 'CA service' -Severity 'High' -Item 'certutil -ping did not report the CA interface alive' `
            -Detail 'CertSvc may be stopped, or the config string is wrong.' `
            -Action 'See raw\certutil-ping.txt. A CA that is not answering cannot be backed up online or queried for issued data.'
    }
    [PSCustomObject]@{ ConfigString = $cfg; PingOk = $pingOk; Note = 'Full output saved under raw\certutil-*.txt' }
}

#endregion

#region ---------------------------------------------------------------- Active Directory PKI objects

Write-Host '[ Active Directory PKI objects ]' -ForegroundColor Cyan

Invoke-Section -Name 'AD Public Key Services objects' -Key 'AdPki' `
    -Precondition { $cs.PartOfDomain } -SkipReason 'Host is not domain joined' -Body {

    $rootDse = [ADSI]'LDAP://RootDSE'
    $cfgNC = "$($rootDse.configurationNamingContext)"
    $pki = "CN=Public Key Services,CN=Services,$cfgNC"

    function Convert-CertBytes { param($Bytes)
        try { New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [byte[]]$Bytes) } catch { $null } }

    # Enrollment Services: one object per enterprise CA, with its published template list.
    $enroll = @()
    $myPublished = @()
    foreach ($r in (Search-Ad -Base "CN=Enrollment Services,$pki" -Filter '(objectClass=pKIEnrollmentService)' `
                    -Props @('cn', 'dnshostname', 'certificatetemplates', 'cacertificate', 'whenchanged'))) {
        $tpls = @($r.Properties['certificatetemplates'] | ForEach-Object { [string]$_ })
        $cn = [string]$r.Properties['cn'][0]
        $dns = [string]$r.Properties['dnshostname'][0]
        $cert = $null
        if ($r.Properties['cacertificate'].Count -gt 0) { $cert = Convert-CertBytes $r.Properties['cacertificate'][0] }
        $isThis = ($script:CaName -and $cn -eq $script:CaName)
        if ($isThis) { $myPublished = $tpls }
        $enroll += [PSCustomObject]@{
            Name = $cn; DnsHostName = $dns; IsThisCA = $isThis
            Thumbprint = $(if ($cert) { $cert.Thumbprint } else { $null })
            NotAfter = $(if ($cert) { $cert.NotAfter } else { $null })
            PublishedTemplateCount = $tpls.Count; PublishedTemplates = $tpls
        }
    }
    if ($script:CaName -and -not (@($enroll | Where-Object IsThisCA).Count)) {
        Add-Finding -Area 'AD PKI' -Severity 'Medium' -Item 'No Enrollment Services object matches this CA name' `
            -Detail 'Expected for a standalone CA. For an enterprise CA it means the object is missing or named differently.' `
            -Action 'Review the list of enterprise CAs in the forest in json\AdPki.json.'
    }
    if (@($enroll).Count -gt 1) {
        Add-Finding -Area 'AD PKI' -Severity 'Info' -Item "$(@($enroll).Count) enterprise CAs registered in the forest" `
            -Detail (($enroll | ForEach-Object { "$($_.Name) on $($_.DnsHostName)" }) -join '; ') `
            -Action 'Confirm which one is being migrated and whether the others are dependants or stale objects.'
    }

    # Certificate templates, with enrollment and autoenrollment principals for the ones this CA publishes.
    $templates = @()
    foreach ($r in (Search-Ad -Base "CN=Certificate Templates,$pki" -Filter '(objectClass=pKICertificateTemplate)' `
                    -Props @('cn', 'displayname', 'mspki-template-schema-version', 'revision', 'mspki-enrollment-flag',
                             'mspki-certificate-name-flag', 'pkiexpirationperiod', 'pkioverlapperiod', 'mspki-cert-template-oid', 'whenchanged'))) {
        $cn = [string]$r.Properties['cn'][0]
        $published = ($myPublished -contains $cn)
        $validDays = $null
        if ($r.Properties['pkiexpirationperiod'].Count -gt 0) {
            try { $validDays = [math]::Round(-([BitConverter]::ToInt64([byte[]]$r.Properties['pkiexpirationperiod'][0], 0)) / 864000000000) } catch { }
        }
        $enrollers = @()
        if ($published) { try { $enrollers = @(Get-TemplateEnrollers -DirEntry $r.GetDirectoryEntry()) } catch { } }
        $templates += [PSCustomObject]@{
            Name = $cn; DisplayName = [string]$r.Properties['displayname'][0]
            SchemaVersion = $r.Properties['mspki-template-schema-version'][0]
            Revision = $r.Properties['revision'][0]
            ValidityDays = $validDays
            Oid = [string]$r.Properties['mspki-cert-template-oid'][0]
            WhenChanged = $r.Properties['whenchanged'][0]
            PublishedOnThisCA = $published
            EnrollPrincipals = $enrollers
        }
    }
    foreach ($p in $myPublished) {
        if (-not ($templates | Where-Object { $_.Name -eq $p })) {
            Add-Finding -Area 'Templates' -Severity 'Medium' -Item "Published template not found in AD: $p" `
                -Detail 'The CA lists a template with no matching template object.' -Action 'Stale entry. Clean up rather than carry forward.'
        }
    }

    # NTAuth, root store, AIA, CDP, KRA.
    $ntauth = @()
    try {
        $de = [ADSI]"LDAP://CN=NTAuthCertificates,$pki"
        foreach ($b in $de.Properties['cACertificate']) {
            $c = Convert-CertBytes $b
            if ($c) { $ntauth += [PSCustomObject]@{ Subject = $c.Subject; Thumbprint = $c.Thumbprint; NotAfter = $c.NotAfter } }
        }
    } catch { }

    $rootStore = @()
    foreach ($r in (Search-Ad -Base "CN=Certification Authorities,$pki" -Filter '(objectClass=certificationAuthority)' -Props @('cn', 'cacertificate'))) {
        $c = $null; if ($r.Properties['cacertificate'].Count -gt 0) { $c = Convert-CertBytes $r.Properties['cacertificate'][0] }
        $rootStore += [PSCustomObject]@{ Name = [string]$r.Properties['cn'][0]; NotAfter = $(if ($c) { $c.NotAfter } else { $null }) }
    }

    $aiaObjs = @()
    foreach ($r in (Search-Ad -Base "CN=AIA,$pki" -Filter '(objectClass=certificationAuthority)' -Props @('cn', 'whenchanged'))) {
        $aiaObjs += [PSCustomObject]@{ Name = [string]$r.Properties['cn'][0]; WhenChanged = $r.Properties['whenchanged'][0] }
    }

    $cdpObjs = @()
    foreach ($h in (Search-Ad -Base "CN=CDP,$pki" -Filter '(objectClass=container)' -Props @('cn', 'distinguishedname'))) {
        $hostName = [string]$h.Properties['cn'][0]
        $dn = [string]$h.Properties['distinguishedname'][0]
        $kids = @()
        try {
            foreach ($k in (Search-Ad -Base $dn -Filter '(objectClass=*)' -Props @('cn', 'whenchanged'))) {
                $kids += [PSCustomObject]@{ Name = [string]$k.Properties['cn'][0]; WhenChanged = $k.Properties['whenchanged'][0] }
            }
        } catch { }
        $cdpObjs += [PSCustomObject]@{ Host = $hostName; Children = $kids }
    }

    foreach ($co in $cdpObjs) {
        Add-Finding -Area 'AD PKI' -Severity 'Info' -Item ("CDP container CN={0}" -f $co.Host) `
            -Detail ("{0} CRL object(s): {1}" -f @($co.Children).Count, ((@($co.Children) | ForEach-Object { $_.Name }) -join ', ')) `
            -Action 'These are the LDAP CDP objects referenced by issued certificates. The new CA must keep publishing into this container (literal name, not %2) or they go stale.'
    }

    $kra = @()
    try {
        foreach ($r in (Search-Ad -Base "CN=KRA,$pki" -Filter '(objectClass=*)' -Props @('cn', 'cacertificate'))) {
            $c = $null; if ($r.Properties['cacertificate'].Count -gt 0) { $c = Convert-CertBytes $r.Properties['cacertificate'][0] }
            $kra += [PSCustomObject]@{ Name = [string]$r.Properties['cn'][0]; Subject = $(if ($c) { $c.Subject } else { $null }); NotAfter = $(if ($c) { $c.NotAfter } else { $null }) }
        }
    } catch { }

    $oids = @()
    try {
        foreach ($r in (Search-Ad -Base "CN=OID,$pki" -Filter '(objectClass=msPKI-Enterprise-Oid)' -Props @('cn', 'displayname', 'mspki-cert-template-oid'))) {
            $oids += [PSCustomObject]@{ Name = [string]$r.Properties['cn'][0]; DisplayName = [string]$r.Properties['displayname'][0]; Oid = [string]$r.Properties['mspki-cert-template-oid'][0] }
        }
    } catch { }

    [PSCustomObject]@{
        ConfigNC = $cfgNC
        EnrollmentServices = $enroll
        Templates = $templates
        NTAuthCertificates = $ntauth
        CertificationAuthorities = $rootStore
        AIAObjects = $aiaObjs
        CDPContainers = $cdpObjs
        KRAObjects = $kra
        EnterpriseOids = $oids
    }
}

#endregion

#region ---------------------------------------------------------------- Publishing and enrollment endpoints

Write-Host '[ Publishing and enrollment endpoints ]' -ForegroundColor Cyan

Invoke-Section -Name 'CertEnroll directory, published CRLs and CAPolicy.inf' -Key 'CertEnroll' `
    -Precondition { [bool]$script:CaName } -SkipReason 'No CA configured' -Body {

    $dir = Join-Path $env:SystemRoot 'System32\CertSrv\CertEnroll'
    $files = @()
    $crls = @()
    if (Test-Path -LiteralPath $dir) {
        $files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
                   Select-Object Name, Length, LastWriteTime)
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter *.crl -File -ErrorAction SilentlyContinue | Select-Object -First 12)) {
            $dump = Invoke-Certutil @('-dump', $f.FullName)
            Save-Raw -Name ("crl-dump-{0}.txt" -f $f.Name) -Lines $dump
            $this = $null; $next = $null
            foreach ($l in $dump) {
                if ($l -match '^\s*ThisUpdate:\s*(.+?)\s*$') { $this = $Matches[1] }
                if ($l -match '^\s*NextUpdate:\s*(.+?)\s*$') { $next = $Matches[1] }
            }
            $dt = [datetime]::MinValue
            $hoursLeft = $null
            if ($next -and [datetime]::TryParse($next, [ref]$dt)) {
                $hoursLeft = [math]::Round(($dt - (Get-Date)).TotalHours, 1)
                if ($hoursLeft -lt 0) {
                    if ($f.LastWriteTime -gt (Get-Date).AddDays(-30)) {
                        Add-Finding -Area 'CRL' -Severity 'High' -Item $f.Name `
                            -Detail "Expired (NextUpdate $next) but written within the last 30 days." `
                            -Action 'Publishing is running and the CRL is still expired. Fix before touching anything else, or the migration inherits an outage.'
                    }
                    else {
                        Add-Finding -Area 'CRL' -Severity 'Info' -Item $f.Name `
                            -Detail ("Expired (NextUpdate {0}); file untouched since {1:yyyy-MM-dd}." -f $next, $f.LastWriteTime) `
                            -Action 'Stale CRL from a retired CA key generation. Not a current outage.'
                    }
                }
            }
            $crls += [PSCustomObject]@{ File = $f.Name; ThisUpdate = $this; NextUpdate = $next; HoursUntilNextUpdate = $hoursLeft; Bytes = $f.Length }
        }
    }
    $share = $null
    try { $share = Get-SmbShare -Name 'CertEnroll' -ErrorAction SilentlyContinue | Select-Object Name, Path, Description } catch { }

    $policyFile = Join-Path $env:SystemRoot 'CAPolicy.inf'
    $policy = $null
    if (Test-Path -LiteralPath $policyFile) {
        $policy = @(Get-Content -LiteralPath $policyFile | ForEach-Object { [string]$_ })
        Copy-Item -LiteralPath $policyFile -Destination (Join-Path $script:RawDir 'CAPolicy.inf') -ErrorAction SilentlyContinue
    }
    else {
        Add-Finding -Area 'CA config' -Severity 'Low' -Item 'No CAPolicy.inf on the source' `
            -Detail "$policyFile not found." -Action 'Nothing to carry. Decide whether the new CA should have one (renewal key length, CRL overlap, policy statements) before installing.'
    }

    [PSCustomObject]@{ Directory = $dir; Files = $files; Crls = $crls; CertEnrollShare = $share; CAPolicyInf = $policy }
}

Invoke-Section -Name 'IIS enrollment and CDP endpoints' -Key 'IIS' `
    -Precondition { Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp' } -SkipReason 'IIS not installed' -Body {

    Import-Module WebAdministration -ErrorAction SilentlyContinue
    if (-not (Get-Command Get-Website -ErrorAction SilentlyContinue)) { return 'IIS present but WebAdministration module unavailable' }

    $pattern = 'CertSrv|CertEnroll|CertificateAuthority|ADPolicyProvider|_CES_|_CEP_|mscep|Enrollment'
    $sites = @(Get-Website | ForEach-Object {
        [PSCustomObject]@{
            Name = $_.Name; State = $_.State; PhysicalPath = $_.physicalPath
            Bindings = @($_.bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation) $($_.sslFlags)" })
        } })
    $apps = @(Get-WebApplication -ErrorAction SilentlyContinue |
              Where-Object { $_.path -match $pattern -or $_.PhysicalPath -match $pattern } |
              Select-Object path, applicationPool, PhysicalPath)
    $vdirs = @(Get-WebVirtualDirectory -ErrorAction SilentlyContinue |
               Where-Object { $_.path -match $pattern -or $_.physicalPath -match $pattern } |
               Select-Object path, physicalPath, userName)

    if (@($vdirs | Where-Object { $_.path -match 'CertEnroll' }).Count -gt 0) {
        Add-Finding -Area 'CDP hosting' -Severity 'High' -Item 'This server serves CertEnroll over HTTP' `
            -Detail 'IIS publishes the CRL and AIA files from this host.' `
            -Action 'If an embedded HTTP CDP or AIA URL points here, that name must keep serving the files after cutover. Decide where it moves and what keeps the old URL alive.'
    }
    $sslBindings = @()
    foreach ($s in $sites) { foreach ($b in $s.Bindings) { if ($b -match '^https') { $sslBindings += "$($s.Name): $b" } } }
    if ($sslBindings.Count -gt 0 -and @($apps | Where-Object { $_.path -match 'CertSrv' }).Count -gt 0) {
        Add-Finding -Area 'Web Enrollment' -Severity 'Medium' -Item 'Web Enrollment is served over HTTPS' `
            -Detail ($sslBindings -join '; ') -Action 'The binding certificate may name the old server. Reissue for the new name.'
    }
    [PSCustomObject]@{ Sites = $sites; EnrollmentApplications = $apps; EnrollmentVirtualDirectories = $vdirs }
}

#endregion

#region ---------------------------------------------------------------- Issued data and dependants

Write-Host '[ Issued certificate data ]' -ForegroundColor Cyan

Invoke-Section -Name 'Issued certificate database summary' -Key 'IssuedSummary' `
    -Precondition { $script:CaName -and $IncludeIssuedSummary } -SkipReason 'IncludeIssuedSummary not specified' -Body {

    $cfg = $script:CaConfig
    $disp = @{ 20 = 'Issued'; 21 = 'Revoked'; 30 = 'Failed'; 31 = 'Denied'; 9 = 'Pending' }
    $counts = [ordered]@{}
    foreach ($k in @(20, 21, 30, 31, 9)) {
        $o = Invoke-Certutil @('-config', $cfg, '-view', '-restrict', "Disposition=$k", '-out', 'RequestID')
        $counts[$disp[$k]] = @($o | Where-Object { $_ -match '^\s*Row\s+\d+' }).Count
    }

    $today  = (Get-Date).ToString('d')
    $future = (Get-Date).AddDays($ExpiryWindowDays).ToString('d')

    $tplRaw = Invoke-Certutil @('-config', $cfg, '-view', '-restrict', "Disposition=20,NotAfter>=$today", '-out', 'CertificateTemplate')
    Save-Raw -Name 'issued-valid-by-template.txt' -Lines $tplRaw
    $byTemplate = @($tplRaw | Where-Object { $_ -match '^\s*Certificate Template:\s*(.+?)\s*$' } |
                    ForEach-Object { $Matches[1] } | Group-Object | Sort-Object Count -Descending |
                    Select-Object @{ n = 'Template'; e = { $_.Name } }, Count)

    $expRaw = Invoke-Certutil @('-config', $cfg, '-view', '-restrict', "Disposition=20,NotAfter>=$today,NotAfter<=$future",
                                '-out', 'RequestID,CommonName,NotAfter,CertificateTemplate')
    Save-Raw -Name 'issued-expiring-window.txt' -Lines $expRaw
    $expiring = @($expRaw | Where-Object { $_ -match '^\s*Row\s+\d+' }).Count

    if ($counts['Pending'] -gt 0) {
        Add-Finding -Area 'CA database' -Severity 'Medium' -Item "$($counts['Pending']) pending request(s)" `
            -Detail 'Pending requests live in the CA database.' -Action 'Resolve or accept that they move with the database restore.'
    }
    if (@($byTemplate).Count -gt 0) {
        Add-Finding -Area 'Issued certificates' -Severity 'Info' -Item 'Valid issued certificates by template' `
            -Detail ((@($byTemplate) | ForEach-Object { "{0}: {1}" -f $_.Template, $_.Count }) -join '; ') `
            -Action 'These are live consumers of this CA. Machine certificates in volume usually mean autoenrollment or a request policy feeding something like 802.1X. Find what.'
    }
    if ($expiring -gt 0) {
        Add-Finding -Area 'Issued certificates' -Severity 'Info' -Item "$expiring valid certificate(s) expire within $ExpiryWindowDays days" `
            -Detail 'See raw\issued-expiring-window.txt.' -Action 'Avoid cutting over during a renewal wave. These are also your list of live dependants.'
    }
    [PSCustomObject]@{
        CountsByDisposition = $counts; ValidIssuedByTemplate = $byTemplate
        ExpiringWithinDays = $ExpiryWindowDays; ExpiringCount = $expiring
        Note = 'Row counts parsed from certutil -view output. Compare to raw\ files.'
    }
}

Invoke-Section -Name 'Other machine certificates' -Key 'MachineCerts' -Body {
    $now = Get-Date
    Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | ForEach-Object {
        $san = ($_.Extensions | Where-Object { $_.Oid.FriendlyName -eq 'Subject Alternative Name' } |
                ForEach-Object { $_.Format($false) }) -join '; '
        $days = [math]::Round(($_.NotAfter - $now).TotalDays)
        $named = Test-HostReference -Text ($_.Subject + ' ' + $san)
        [PSCustomObject]@{
            Subject = $_.Subject; Issuer = $_.Issuer; NotAfter = $_.NotAfter; DaysRemaining = $days
            Thumbprint = $_.Thumbprint; HasPrivateKey = $_.HasPrivateKey; SAN = $san
            EKU = (($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }) -join ', ')
            NamesThisServer = $named
        }
    }
}

Invoke-Section -Name 'Scheduled tasks touching certutil or CertEnroll' -Key 'Tasks' -Body {
    Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } | ForEach-Object {
        $actions = @($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" })
        $text = ($actions -join ' ')
        if ($text -match 'certutil|CertEnroll|\.crl|certsrv') {
            Add-Finding -Area 'Scheduled task' -Severity 'Medium' -Item ($_.TaskPath + $_.TaskName) `
                -Detail $text -Action 'Custom CRL or publishing job. Recreate on the destination and confirm the run-as account.'
            [PSCustomObject]@{ TaskName = $_.TaskName; TaskPath = $_.TaskPath; RunAs = $_.Principal.UserId; Actions = $actions; State = $_.State.ToString() }
        }
    }
}

Invoke-Section -Name 'CA event log (errors and warnings, 30 days)' -Key 'Events' -Body {
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Microsoft-Windows-CertificationAuthority'
                                              Level = 1, 2, 3; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 100 -ErrorAction SilentlyContinue)
    if ($ev.Count -gt 0) {
        Add-Finding -Area 'CA health' -Severity 'Medium' -Item "$($ev.Count) CA error/warning event(s) in the last 30 days" `
            -Detail 'See json\Events.json.' -Action 'Understand them before the move so they are not blamed on it.'
    }
    $ev | Select-Object -First 50 TimeCreated, Id, LevelDisplayName, @{ n = 'Message'; e = { ($_.Message -split "`r?`n")[0] } }
}

Invoke-Section -Name 'CDP and AIA reachability (certutil -urlfetch)' -Key 'UrlTest' `
    -Precondition { $script:CaName -and $TestUrls } -SkipReason 'TestUrls not specified' -Body {
    $out = @()
    # Only the active CA certificate is tested. Expired generations always report time-validity errors,
    # and a self-signed root has no CDP or AIA of its own, so this checks the chain and the CA's own revocation path.
    foreach ($f in @(Get-ChildItem -LiteralPath $script:RawDir -Filter 'ca-*.cer' -ErrorAction SilentlyContinue)) {
        if ($script:ActiveThumb -and $f.Name -notlike "*$($script:ActiveThumb)*") { continue }
        $o = Invoke-Certutil @('-verify', '-urlfetch', $f.FullName)
        Save-Raw -Name ("urlfetch-{0}.txt" -f $f.BaseName) -Lines $o
        $text = ($o -join "`n")
        $completed = [bool]($o | Where-Object { $_ -match 'CertUtil: -verify command completed successfully' })
        $chainErr  = [regex]::IsMatch($text, 'dwErrorStatus\s*=\s*(?!0\b)\S')
        if (-not $completed -or $chainErr) {
            Add-Finding -Area 'Revocation URLs' -Severity 'High' -Item $f.Name `
                -Detail ('certutil -verify -urlfetch: completed={0}, chain error status present={1}.' -f $completed, $chainErr) `
                -Action 'Read raw\urlfetch-*.txt. Fix before the move so existing failures are not blamed on it.'
        }
        $out += [PSCustomObject]@{ CaCertFile = $f.Name; Completed = $completed; ChainErrorStatus = $chainErr }
    }
    $out
}

#endregion

#region ---------------------------------------------------------------- Reporting

Write-Host ''
Write-Host '[ Writing output ]' -ForegroundColor Cyan

$script:Data['CollectionLedger'] = $script:Ledger
$script:Data['Findings'] = $script:Findings
$script:Data['Meta'] = [PSCustomObject]@{
    ScriptVersion = '2.0.0'; KitVersion = '2.0.0'; CollectedAt = (Get-Date).ToString('o'); CollectedBy = "$env:USERDOMAIN\$env:USERNAME"
    Parameters = [PSCustomObject]@{ IncludeIssuedSummary = [bool]$IncludeIssuedSummary; TestUrls = [bool]$TestUrls; ExpiryWindowDays = $ExpiryWindowDays }
}
Save-Json -Name 'Findings' -Object $script:Findings
Save-Json -Name 'CollectionLedger' -Object $script:Ledger
try { ConvertTo-Json -InputObject $script:Data -Depth 6 | Out-File (Join-Path $outDir 'ca-discovery.json') -Encoding UTF8 } catch { }

$script:Findings | Export-Csv (Join-Path $outDir 'findings.csv') -NoTypeInformation -Encoding UTF8

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# CA discovery ledger - $env:COMPUTERNAME")
[void]$md.AppendLine('')
[void]$md.AppendLine('Read first. Failed or Skipped is a gap in the data, not an absence in the environment.')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Section | Status | Seconds | Detail |')
[void]$md.AppendLine('|---|---|---|---|')
foreach ($l in $script:Ledger) { [void]$md.AppendLine("| $($l.Section) | $($l.Status) | $($l.Seconds) | $($l.Detail) |") }
$md.ToString() | Out-File (Join-Path $outDir 'LEDGER.md') -Encoding UTF8

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# CA report - $env:COMPUTERNAME")
[void]$md.AppendLine('')
[void]$md.AppendLine("Collected $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERDOMAIN\$env:USERNAME")
[void]$md.AppendLine('')
$cfgData = $script:Data['CAConfig']
if ($cfgData) {
    [void]$md.AppendLine('## CA summary')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Field | Value |')
    [void]$md.AppendLine('|---|---|')
    foreach ($row in @(
        @('CA name', $cfgData.CAName), @('Type', $cfgData.CATypeName), @('Host', $fqdn),
        @('Key provider', $cfgData.Provider), @('Hash', $cfgData.HashAlgorithm),
        @('Issued cert validity', $cfgData.ValidityPeriod), @('CRL period / overlap', "$($cfgData.CRLPeriod) / $($cfgData.CRLOverlap)"),
        @('Delta CRL period / overlap', "$($cfgData.DeltaCRLPeriod) / $($cfgData.DeltaCRLOverlap)"),
        @('Database', "$($cfgData.DBFile) ($($cfgData.DBSizeMB) MB, $($cfgData.DBLogFiles) log files)"),
        @('Key archival (KRA certs)', $cfgData.KRACertCount))) {
        [void]$md.AppendLine("| $($row[0]) | $($row[1]) |")
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('## Published CDP and AIA locations')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Kind | Flags | Meaning | Location | Matches this server |')
    [void]$md.AppendLine('|---|---|---|---|---|')
    foreach ($u in (@($cfgData.CDP) + @($cfgData.AIA))) {
        [void]$md.AppendLine("| $($u.Kind) | $($u.Flags) | $($u.FlagMeaning) | ``$($u.Location)`` | $($u.HostMatched) |")
    }
    [void]$md.AppendLine('')
}
$ad = $script:Data['AdPki']
if ($ad) {
    [void]$md.AppendLine('## Enterprise CAs in the forest')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| CA | Host | This CA | Published templates |')
    [void]$md.AppendLine('|---|---|---|---|')
    foreach ($e in $ad.EnrollmentServices) { [void]$md.AppendLine("| $($e.Name) | $($e.DnsHostName) | $($e.IsThisCA) | $($e.PublishedTemplateCount) |") }
    [void]$md.AppendLine('')
    $pub = @($ad.Templates | Where-Object PublishedOnThisCA)
    if ($pub.Count -gt 0) {
        [void]$md.AppendLine('## Templates published on this CA')
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| Template | Schema | Validity (days) | Enroll / AutoEnroll principals |')
        [void]$md.AppendLine('|---|---|---|---|')
        foreach ($t in $pub) {
            $pr = (@($t.EnrollPrincipals) | ForEach-Object { "$($_.Principal) ($($_.Right))" }) -join '; '
            [void]$md.AppendLine("| $($t.Name) | $($t.SchemaVersion) | $($t.ValidityDays) | $pr |")
        }
        [void]$md.AppendLine('')
    }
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
[void]$md.AppendLine('## Not visible from the CA host')
[void]$md.AppendLine('')
[void]$md.AppendLine('Consumers of certificates this CA issued. The issued-by-template data narrows the search; it does not name the consumers.')
[void]$md.AppendLine('')
foreach ($i in @('LDAPS and Kerberos certificates on domain controllers', 'RDP, RD Gateway and RDS role certificates',
    'NPS, 802.1X, Wi-Fi and VPN (SSLVPN, IPsec) certificates', 'Firewall, load balancer and appliance trust stores that hold the CA certificate',
    'Web servers and internal applications using certificates from this CA', 'Autoenrollment GPOs and enrollment policy URLs',
    'S/MIME, code signing, and smart card logon certificates', 'MDM, NDES and SCEP clients', 'Offline root or parent CA reachability and its CRL expiry',
    'Backup jobs that capture the CA database or system state')) { [void]$md.AppendLine("- [ ] $i") }
$md.ToString() | Out-File (Join-Path $outDir 'CA-REPORT.md') -Encoding UTF8

Stop-Transcript | Out-Null

Write-Host ''
Write-Host 'CA discovery complete.' -ForegroundColor Green
Write-Host ("Output   : {0}" -f $outDir)
Write-Host ("Sections : {0} collected, {1} skipped, {2} failed, {3} empty" -f
    @($script:Ledger | Where-Object Status -eq 'Collected').Count, @($script:Ledger | Where-Object Status -eq 'Skipped').Count,
    @($script:Ledger | Where-Object Status -eq 'Failed').Count, @($script:Ledger | Where-Object Status -eq 'Empty').Count)
Write-Host ("Findings : {0} ({1} blocker, {2} high)" -f $script:Findings.Count,
    @($script:Findings | Where-Object Severity -eq 'Blocker').Count, @($script:Findings | Where-Object Severity -eq 'High').Count)
Write-Host ''
Write-Host 'Zip the whole folder. Read LEDGER.md first, then CA-REPORT.md.' -ForegroundColor Cyan

#endregion
