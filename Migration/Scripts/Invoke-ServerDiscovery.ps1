#Requires -Version 4.0
<#
.SYNOPSIS
    Read-only discovery of everything a Windows Server runs and everything it serves to the
    network. Step 2 of the Migration toolkit ("Export"). Produces Claude-ready JSON, CSV and
    Markdown, plus the native exports the import side needs (printbrm, DHCP, share registry).

.DESCRIPTION
    Run this ON the server being migrated (the source), elevated. It makes no changes.
    Every collector is wrapped and recorded in a completeness ledger, so a failed or skipped
    collector is visible in the output rather than silently missing. Each section is written
    to disk the moment it is collected, with a hand-rolled JSON writer and a CSV sidecar, so
    the PowerShell 4.0 serialization problem that once dropped all share data cannot recur.

    Output: <OutputPath>\<HOST>-Discovery-<stamp>\ and a .zip of it.
        LEDGER.md             Collector status. Read this first.
        REFERENCES.md         Everything in the environment pointing at this server.
        SUMMARY.md            Human-readable report.
        discovery.json        Full structured dump (assembled from sections\).
        sections\NN-Key.json  One file per collector (CliXml fallback if JSON fails).
        csv\*.csv             Tabular sidecars (shares, ACLs, apps, services, tasks, DNS, DHCP...).
        raw\                  printbrm export, DHCP export (+ netsh), LanmanServer share key, net share,
                              roles list, GPO XML, dcdiag, repadmin.
        CLAUDE-BUNDLE\        The files to upload to a Claude project, with a README for Claude.
        transcript.log

    Runs on Server 2012 R2, 2016, 2019, 2022 and 2025 (PowerShell 4.0 and later).

.PARAMETER OutputPath
    Parent folder for the output. Defaults to the toolkit's Output folder.
.PARAMETER IncludeFileScan
    Share sizes and file counts with robocopy /L, in parallel. Read-only, can be slow.
.PARAMETER IncludeLongPathScan
    Paths over 255 characters inside shares (robocopy /L). Implies IncludeFileScan.
.PARAMETER IncludeDhcpLeases
    Export active DHCP leases per scope.
.PARAMETER IncludeLogonAnalysis
    Mine the Security log (4624) for inbound logon sources.
.PARAMETER LogonAnalysisDays
    Days of Security log to mine. Default 7.
.PARAMETER SampleMinutes
    Sample live SMB sessions and TCP connections over this many minutes. Default 0 (one snapshot).
.PARAMETER AclDepth
    Folder levels below each share root to scan for explicit / broken-inheritance NTFS ACLs. Default 2.
.PARAMETER KerberosResultSize
    Cap on users and computers checked for msDS-SupportedEncryptionTypes. Default 5000, 0 = all.
.PARAMETER Sanitize
    Also write a tokenized copy (<folder>-Sanitized) with names, domains and IPs replaced.
.PARAMETER SanitizeTerms
    Extra words to replace in the sanitized copy (client name, site names...).
.PARAMETER RunCompanions
    If AD CS or NPS is detected, run Invoke-CADiscovery / Invoke-NpsDiscovery afterwards.
.PARAMETER NoZip
    Do not zip the output folder.

.EXAMPLE
    .\Invoke-ServerDiscovery.ps1
.EXAMPLE
    .\Invoke-ServerDiscovery.ps1 -IncludeFileScan -IncludeLongPathScan -SampleMinutes 30 -Sanitize

.NOTES
    Toolkit version: see Lib\MigrationKit.psm1 ($KitVersion). Merges discovery v1.6, the 2023
    Migration export (printbrm, DHCP, roles, share registry key, info report) and Get-ShareBaseline.
    Read-only: writes only inside its own output folder.
#>

[CmdletBinding()]
param(
    [string]$OutputPath,
    [switch]$IncludeFileScan,
    [switch]$IncludeLongPathScan,
    [switch]$IncludeDhcpLeases,
    [switch]$IncludeLogonAnalysis,
    [int]$LogonAnalysisDays = 7,
    [int]$SampleMinutes = 0,
    [int]$AclDepth = 2,
    [int]$KerberosResultSize = 5000,
    [switch]$Sanitize,
    [string[]]$SanitizeTerms = @(),
    [switch]$RunCompanions,
    [switch]$NoZip,
    # Development/testing only: run without elevation (many collectors will fail or skip).
    [switch]$SkipElevationCheck
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
if ($IncludeLongPathScan) { $IncludeFileScan = $true }

$kitRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $kitRoot 'Lib\MigrationKit.psm1') -Force -DisableNameChecking
if (-not $OutputPath) { $OutputPath = Join-Path $kitRoot 'Output' }

#region ---------------------------------------------------------------- Startup

if (-not (Test-Elevated) -and -not $SkipElevationCheck) {
    Write-Error 'This script must run in an elevated PowerShell session. Right-click, Run as Administrator.'
    return
}

$Kit     = New-KitRun -OutputPath $OutputPath -Kind 'Discovery'
$outDir  = $Kit.OutDir
$rawDir  = $Kit.RawDir
$osInfo  = Get-KitOsInfo

Start-Transcript -Path (Join-Path $outDir 'transcript.log') -Force | Out-Null

Write-Host ''
Write-Host ("Server Discovery - Migration toolkit v{0} - read only" -f (Get-KitVersion)) -ForegroundColor Cyan
Write-Host ("Host       : {0}" -f $env:COMPUTERNAME)
Write-Host ("OS         : {0} (build {1}, Server {2})" -f $osInfo.Caption, $osInfo.Build, $osInfo.Release)
Write-Host ("PowerShell : {0}" -f $osInfo.PSVersion)
Write-Host ("Output     : {0}" -f $outDir)
if ($osInfo.PSMajor -lt 5) {
    Write-Host ''
    Write-Host 'PowerShell 4.0 detected. Local accounts, time zone, allocation unit size and printer' -ForegroundColor Yellow
    Write-Host 'security descriptors use fallback methods; fidelity is noted in the ledger. WMF 5.1 is' -ForegroundColor Yellow
    Write-Host 'not required on the source.' -ForegroundColor Yellow
}
Write-Host ''

$cs = Get-CimCompat -ClassName Win32_ComputerSystem
$identity = Set-KitIdentity
$fqdn = $identity.FQDN
[void](Save-KitSection -Key 'Identity' -Object $identity)

Write-Host 'Identity tokens used for reference matching:' -ForegroundColor Cyan
$identity.AllTokens | ForEach-Object { Write-Host ("  {0}" -f $_) }
Write-Host ''

#endregion

#region ---------------------------------------------------------------- Platform

Write-Host '[ Platform ]' -ForegroundColor Cyan

Invoke-Collector -Name 'Hardware and documentation facts' -Key 'Hardware' -Body {
    Get-KitHardwareFacts
}

Invoke-Collector -Name 'Operating system and hardware' -Key 'System' -Body {
    $os  = Get-CimCompat -ClassName Win32_OperatingSystem
    $bio = Get-CimCompat -ClassName Win32_BIOS
    $cpu = @(Get-CimCompat -ClassName Win32_Processor)
    $hwf = $Kit.Data['Hardware']   # licensing already queried there (SoftwareLicensingProduct is slow)

    $hypervisor = switch -Regex ($cs.Manufacturer + ' ' + $cs.Model) {
        'VMware'     { 'VMware' ; break }
        'Microsoft.*Virtual' { 'Hyper-V' ; break }
        'Xen'        { 'Xen' ; break }
        'QEMU|KVM'   { 'KVM' ; break }
        'Amazon|EC2' { 'AWS' ; break }
        default      { 'Physical or unknown' }
    }

    [PSCustomObject]@{
        ComputerName     = $env:COMPUTERNAME
        FQDN             = $fqdn
        Domain           = $cs.Domain
        DomainRole       = $cs.DomainRole   # 4/5 = domain controller
        IsDomainController = ($cs.DomainRole -in 4,5)
        OSName           = $os.Caption
        OSVersion        = $os.Version
        OSBuild          = $os.BuildNumber
        OSEdition        = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
        UBR              = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
        InstallDate      = $os.InstallDate
        LastBootUpTime   = $os.LastBootUpTime
        UptimeDays       = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
        Manufacturer     = $cs.Manufacturer
        Model            = $cs.Model
        Hypervisor       = $hypervisor
        SerialNumber     = $bio.SerialNumber
        BIOSVersion      = ($bio.SMBIOSBIOSVersion)
        LogicalProcessors= $cs.NumberOfLogicalProcessors
        Sockets          = $cs.NumberOfProcessors
        CPUModel         = ($cpu | Select-Object -First 1 -ExpandProperty Name)
        MemoryGB         = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        PowerShellVersion= $PSVersionTable.PSVersion.ToString()
        DotNetRelease    = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
        LegacySource     = ([int]$os.BuildNumber -le 9600)   # 9600 = Server 2012 R2
        LicenseStatus    = $hwf.LicenseStatus
        LicenseChannel   = $hwf.LicenseChannel
        PartialProductKey= $hwf.PartialProductKey
        TimeZone         = Get-TimeZoneCompat
        PendingReboot    = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                                  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'))
    }
}

Invoke-Collector -Name 'Installed roles and features' -Key 'Roles' `
    -Precondition { [bool](Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) -or (Test-ModulePresent 'ServerManager') } `
    -SkipReason 'ServerManager / Get-WindowsFeature not available (client OS)' -Body {
    Import-Module ServerManager -ErrorAction Stop
    $r = @(Get-WindowsFeature | Where-Object Installed |
        Select-Object Name, DisplayName, FeatureType, Path, Depth)
    # Exact feature names, one per line: replayable with Install-WindowsFeature (v1 used substring matches)
    ($r | ForEach-Object { $_.Name }) | Out-File (Join-Path $rawDir 'roles-installed.txt') -Encoding UTF8
    $r
}

Invoke-Collector -Name 'Storage and volumes' -Key 'Storage' -Body {
    $vols = Get-Volume -ErrorAction SilentlyContinue |
        Where-Object { $_.DriveLetter -or $_.FileSystemLabel } |
        ForEach-Object {
            $aus = $_.AllocationUnitSize
            if (-not $aus) { $aus = Get-AllocationUnitSize -DriveLetter $_.DriveLetter }
            $pctFree = $null
            if ($_.Size) { $pctFree = [math]::Round(($_.SizeRemaining / $_.Size) * 100, 1) }
            [PSCustomObject]@{
                DriveLetter        = $_.DriveLetter
                FileSystemLabel    = $_.FileSystemLabel
                FileSystem         = $_.FileSystem
                DriveType          = $_.DriveType
                SizeGB             = [math]::Round($_.Size/1GB,2)
                FreeGB             = [math]::Round($_.SizeRemaining/1GB,2)
                PercentFree        = $pctFree
                AllocationUnitSize = $aus
                HealthStatus       = $_.HealthStatus
            }
        }

    $disks = Get-Disk -ErrorAction SilentlyContinue |
        Select-Object Number, FriendlyName, PartitionStyle, BusType,
                      @{n='SizeGB';e={[math]::Round($_.Size/1GB,2)}}, HealthStatus, IsBoot, IsSystem

    $dedup = $null
    if (Get-Command Get-DedupVolume -ErrorAction SilentlyContinue) {
        $dedup = Get-DedupVolume -ErrorAction SilentlyContinue |
            Select-Object Volume, Enabled, UsageType,
                          @{n='SavedGB';e={[math]::Round($_.SavedSpace/1GB,2)}}, SavingsRate
        foreach ($dv in @($dedup | Where-Object Enabled)) {
            Add-Reference -SourceType 'Storage' -Location ("Deduplicated volume {0}" -f $dv.Volume) `
                -Value ("{0} GB saved by deduplication" -f $dv.SavedGB) -Severity 'High' `
                -Remediation 'Robocopy rehydrates deduplicated data. Size the destination volume for the full logical size, or enable and configure deduplication on the destination before seeding.'
        }
    }

    $bitlocker = $null
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        $bitlocker = Get-BitLockerVolume -ErrorAction SilentlyContinue |
            Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod
    }

    $shadow = Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue |
        Select-Object VolumeName, InstallDate, ClientAccessible

    $shadowSched = $null
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        $shadowSched = @(Get-ScheduledTask -TaskName 'ShadowCopyVolume*' -ErrorAction SilentlyContinue | ForEach-Object {
            [PSCustomObject]@{
                Task     = $_.TaskName
                State    = [string]$_.State
                Volume   = (@($_.Actions | ForEach-Object { $_.Arguments }) -join ' ')
                Triggers = @($_.Triggers | ForEach-Object { '{0} {1}' -f $_.CimClass.CimClassName, $_.StartBoundary })
            } })
    }

    [PSCustomObject]@{
        ShadowCopySchedule = $shadowSched
        Volumes     = $vols
        PhysicalDisks = $disks
        Deduplication = $dedup
        BitLocker   = $bitlocker
        ShadowCopies = $shadow
        MountPoints = (Get-CimInstance Win32_MountPoint -ErrorAction SilentlyContinue |
                        Where-Object { $_.Directory -notmatch 'Volume\{' } |
                        Select-Object -First 50 Directory, Volume)
    }
}

#endregion

#region ---------------------------------------------------------------- Networking

Write-Host "[ Networking ]" -ForegroundColor Cyan

Invoke-Collector -Name 'Network adapters and IP configuration' -Key 'Network' -Body {
    $adapters = Get-NetAdapter -IncludeHidden:$false -ErrorAction SilentlyContinue |
        Select-Object Name, InterfaceDescription, InterfaceIndex, Status, MacAddress,
                      LinkSpeed, MtuSize, DriverVersion, VlanID

    $ipconf = foreach ($a in $adapters) {
        $ip  = Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $dns = Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $gw  = Get-NetRoute -InterfaceIndex $a.InterfaceIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            Adapter      = $a.Name
            Status       = $a.Status
            IPAddress    = ($ip.IPAddress -join ', ')
            PrefixLength = ($ip.PrefixLength -join ', ')
            AddressOrigin= ($ip.PrefixOrigin -join ', ')   # Dhcp or Manual
            Gateway      = ($gw.NextHop -join ', ')
            DNSServers   = ($dns.ServerAddresses -join ', ')
            DnsSuffix    = (Get-DnsClient -InterfaceIndex $a.InterfaceIndex -ErrorAction SilentlyContinue).ConnectionSpecificSuffix
            RegisterInDns= (Get-DnsClient -InterfaceIndex $a.InterfaceIndex -ErrorAction SilentlyContinue).RegisterThisConnectionsAddress
        }
    }

    $teams = $null
    if (Get-Command Get-NetLbfoTeam -ErrorAction SilentlyContinue) {
        $teams = Get-NetLbfoTeam -ErrorAction SilentlyContinue |
            Select-Object Name, TeamingMode, LoadBalancingAlgorithm, Members, Status
    }

    [PSCustomObject]@{
        Adapters        = $adapters
        IPConfiguration = $ipconf
        Teams           = $teams
        StaticRoutes    = (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                            Where-Object { $_.DestinationPrefix -ne '0.0.0.0/0' -and $_.Store -eq 'Persistent' } |
                            Select-Object DestinationPrefix, NextHop, RouteMetric, InterfaceAlias)
        HostsFile       = @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
                            Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() } | ForEach-Object { [string]$_ })
        IPv6Enabled     = [bool](Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue |
                            Where-Object Enabled)
    }
}

Invoke-Collector -Name 'Listening ports and owning processes' -Key 'ListeningPorts' -Body {
    $procs = @{}
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_ }
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort -Unique |
        ForEach-Object {
            $p = $procs[[int]$_.OwningProcess]
            [PSCustomObject]@{
                LocalAddress = $_.LocalAddress
                LocalPort    = $_.LocalPort
                ProcessId    = $_.OwningProcess
                ProcessName  = $p.ProcessName
                ProcessPath  = $p.Path
            }
        }
}

Invoke-Collector -Name 'Firewall profiles and enabled inbound rules' -Key 'Firewall' -Body {
    [PSCustomObject]@{
        Profiles = (Get-NetFirewallProfile -ErrorAction SilentlyContinue |
                    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName)
        CustomInboundAllow = (Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction SilentlyContinue |
                    Where-Object { $_.Group -eq $null -or $_.Group -eq '' } |
                    Select-Object -First 200 DisplayName, Profile, Program, Service,
                        @{n='LocalPort';e={ (Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).LocalPort -join ',' }})
    }
}

Invoke-Collector -Name 'SMB server and client configuration' -Key 'SmbConfig' -Body {
    [PSCustomObject]@{
        Server = Get-SmbServerConfiguration -ErrorAction SilentlyContinue |
                 Select-Object EnableSMB1Protocol, EnableSMB2Protocol, RequireSecuritySignature,
                               EnableSecuritySignature, EncryptData, RejectUnencryptedAccess,
                               AutoShareServer, AutoShareWorkstation
        Client = Get-SmbClientConfiguration -ErrorAction SilentlyContinue |
                 Select-Object RequireSecuritySignature, EnableSecuritySignature, EnableMultiChannel
        SMB1FeatureInstalled = $(if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { [bool]((Get-WindowsFeature FS-SMB1 -ErrorAction SilentlyContinue).Installed) } else { $null })
    }
}

Invoke-Collector -Name 'Time source configuration' -Key 'TimeSource' -Body {
    [PSCustomObject]@{
        Configuration = (& w32tm.exe /query /configuration 2>$null)
        Status        = (& w32tm.exe /query /status 2>$null)
        Peers         = (& w32tm.exe /query /peers 2>$null)
    }
}

#endregion

#region ---------------------------------------------------------------- Active Directory

$isDC = $Kit.Data['System'].IsDomainController

Write-Host "[ Active Directory ]" -ForegroundColor Cyan

Invoke-Collector -Name 'Forest, domain and functional levels' -Key 'AdTopology' `
    -Precondition { $isDC -and (Test-ModulePresent 'ActiveDirectory') } `
    -SkipReason 'Not a domain controller, or ActiveDirectory module unavailable' -Body {

    Import-Module ActiveDirectory -ErrorAction Stop
    $forest = Get-ADForest
    $domain = Get-ADDomain
    $schema = (Get-ADObject (Get-ADRootDSE).schemaNamingContext -Properties objectVersion).objectVersion

    $schemaName = switch ($schema) {
        87 {'Server 2016'} 88 {'Server 2019 / 2022'} 91 {'Server 2025'}
        69 {'Server 2012 R2'} 56 {'Server 2012'} 47 {'Server 2008 R2'}
        default {"Unknown ($schema)"}
    }

    $krbtgt = Get-ADUser krbtgt -Properties PasswordLastSet -ErrorAction SilentlyContinue
    $krbtgtAge = $null
    if ($krbtgt.PasswordLastSet) { $krbtgtAge = [math]::Round(((Get-Date) - $krbtgt.PasswordLastSet).TotalDays) }

    [PSCustomObject]@{
        ForestName           = $forest.Name
        ForestFunctionalLevel= $forest.ForestMode.ToString()
        DomainName           = $domain.DNSRoot
        NetBIOSName          = $domain.NetBIOSName
        DomainFunctionalLevel= $domain.DomainMode.ToString()
        SchemaVersion        = $schema
        SchemaVersionName    = $schemaName
        DomainControllers    = (Get-ADDomainController -Filter * |
                                Select-Object Name, HostName, IPv4Address, Site, OperatingSystem,
                                              IsGlobalCatalog, IsReadOnly, OperationMasterRoles)
        FSMO = [PSCustomObject]@{
            SchemaMaster        = $forest.SchemaMaster
            DomainNamingMaster  = $forest.DomainNamingMaster
            PDCEmulator         = $domain.PDCEmulator
            RIDMaster           = $domain.RIDMaster
            InfrastructureMaster= $domain.InfrastructureMaster
        }
        Sites                = (Get-ADReplicationSite -Filter * | Select-Object Name)
        Subnets              = (Get-ADReplicationSubnet -Filter * | Select-Object Name, Site)
        Trusts               = (Get-ADTrust -Filter * -ErrorAction SilentlyContinue |
                                Select-Object Name, Direction, TrustType, ForestTransitive)
        RecycleBinEnabled    = [bool](Get-ADOptionalFeature -Filter "Name -like 'Recycle Bin*'" |
                                Where-Object { $_.EnabledScopes })
        TombstoneLifetimeDays= (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" `
                                -Properties tombstoneLifetime -ErrorAction SilentlyContinue).tombstoneLifetime
        KrbtgtPasswordLastSet= $krbtgt.PasswordLastSet
        KrbtgtPasswordAgeDays= $krbtgtAge
    }
}

Invoke-Collector -Name 'SYSVOL replication engine and AD health' -Key 'AdHealth' `
    -Precondition { $isDC } -SkipReason 'Not a domain controller' -Body {

    $dfsrmig = & dfsrmig.exe /getglobalstate 2>$null
    $repl    = & repadmin.exe /replsummary 2>$null
    $dcdiag  = & dcdiag.exe /q 2>$null

    $repl   | Out-File (Join-Path $rawDir 'repadmin-replsummary.txt') -Encoding UTF8
    $dcdiag | Out-File (Join-Path $rawDir 'dcdiag.txt') -Encoding UTF8

    $engine = if ($dfsrmig -match "'Eliminated'") { 'DFSR' }
              elseif ($dfsrmig -match "'Start'")  { 'FRS - BLOCKER' }
              elseif ($dfsrmig -match "'Prepared'|'Redirected'") { 'Mid-migration - BLOCKER' }
              else { 'Unknown' }

    if ($engine -like '*BLOCKER*') {
        Add-Reference -SourceType 'AD DS' -Location 'SYSVOL replication' -Value $engine `
            -Severity 'Blocker' -Remediation 'Complete dfsrmig to state 3 (Eliminated) before promoting any 2019+ DC.'
    }

    [PSCustomObject]@{
        SysvolEngine      = $engine
        DfsrMigrationState= ($dfsrmig -join "`n")
        ReplSummary       = ($repl -join "`n")
        DcDiagQuiet       = ($dcdiag -join "`n")
        NtdsDitPath       = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue).'DSA Database file'
        SysvolPath        = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -ErrorAction SilentlyContinue).SysVol
    }
}

Invoke-Collector -Name 'Kerberos encryption type posture' -Key 'KerberosPosture' `
    -Precondition { $isDC -and (Test-ModulePresent 'ActiveDirectory') } -Body {

    Import-Module ActiveDirectory -ErrorAction Stop
    # msDS-SupportedEncryptionTypes: null or 0 means the account has never been told to use AES.
    # This is the trigger for the Server 2025 DC coexistence authentication failures.
    $rs = $null
    if ($KerberosResultSize -gt 0) { $rs = $KerberosResultSize }
    $users = @(Get-ADUser -Filter * -Properties 'msDS-SupportedEncryptionTypes' -ResultSetSize $rs)
    $comps = @(Get-ADComputer -Filter * -Properties 'msDS-SupportedEncryptionTypes' -ResultSetSize $rs)

    $noAesUsers = @($users | Where-Object { -not $_.'msDS-SupportedEncryptionTypes' -or $_.'msDS-SupportedEncryptionTypes' -eq 0 })
    $noAesComps = @($comps | Where-Object { -not $_.'msDS-SupportedEncryptionTypes' -or $_.'msDS-SupportedEncryptionTypes' -eq 0 })

    if ($noAesUsers.Count -gt 0) {
        Add-Reference -SourceType 'AD DS' -Location 'msDS-SupportedEncryptionTypes' `
            -Value ("{0} users and {1} computers have no explicit encryption type" -f $noAesUsers.Count, $noAesComps.Count) `
            -Severity 'High' `
            -Remediation 'Confirm AES is negotiated before introducing a Server 2025 DC. RC4-only accounts can fail authentication in a mixed 2025 environment.'
    }

    [PSCustomObject]@{
        UsersSampled            = $users.Count
        ComputersSampled        = $comps.Count
        UsersWithNoEncTypeSet   = $noAesUsers.Count
        ComputersWithNoEncTypeSet = $noAesComps.Count
        DefaultDomainPolicyNote = 'Check Network security: Configure encryption types allowed for Kerberos in the Default Domain Policy.'
        SampleUsers             = ($noAesUsers | Select-Object -First 25 SamAccountName)
    }
}

Invoke-Collector -Name 'AD user path attributes (home, profile, logon script)' -Key 'AdUserPaths' `
    -Precondition { (Test-ModulePresent 'ActiveDirectory') } -Body {

    Import-Module ActiveDirectory -ErrorAction Stop
    $props = 'homeDirectory','homeDrive','profilePath','scriptPath','msTSHomeDirectory','msTSProfilePath'
    $all = Get-ADUser -Filter * -Properties $props

    $withPaths = foreach ($u in $all) {
        $hit = $false
        foreach ($p in $props) { if ($u.$p) { $hit = $true } }
        if (-not $hit) { continue }

        $matched = @()
        foreach ($p in $props) {
            $m = Test-HostReference -Text $u.$p
            if ($m) {
                $matched += $p
                Add-Reference -SourceType 'AD user attribute' -Location ("{0} -> {1}" -f $u.SamAccountName, $p) `
                    -Value $u.$p -MatchedOn $m -Severity 'High' `
                    -Remediation 'Bulk update with Set-ADUser after final data sync, or leave unchanged if the alias and IP are being carried over.'
            }
        }

        [PSCustomObject]@{
            SamAccountName    = $u.SamAccountName
            Enabled           = $u.Enabled
            HomeDirectory     = $u.homeDirectory
            HomeDrive         = $u.homeDrive
            ProfilePath       = $u.profilePath
            ScriptPath        = $u.scriptPath
            TSHomeDirectory   = $u.msTSHomeDirectory
            TSProfilePath     = $u.msTSProfilePath
            ReferencesThisServer = ($matched -join ', ')
        }
    }

    [PSCustomObject]@{
        TotalUsers          = $all.Count
        UsersWithAnyPath    = @($withPaths).Count
        UsersReferencingThisServer = @($withPaths | Where-Object ReferencesThisServer).Count
        Detail              = $withPaths
    }
}

Invoke-Collector -Name 'Service accounts, gMSAs and SPNs' -Key 'ServiceIdentities' `
    -Precondition { (Test-ModulePresent 'ActiveDirectory') } -Body {

    Import-Module ActiveDirectory -ErrorAction Stop
    $spns = @()
    try { $spns = @(& setspn.exe -L $env:COMPUTERNAME 2>$null) } catch { }

    [PSCustomObject]@{
        ComputerSPNs = $spns
        GMSAs        = (Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword -ErrorAction SilentlyContinue |
                        Select-Object Name, ObjectClass, PrincipalsAllowedToRetrieveManagedPassword)
        UsersWithSPNs= (Get-ADUser -Filter { ServicePrincipalName -like '*' } -Properties ServicePrincipalName -ErrorAction SilentlyContinue |
                        Select-Object SamAccountName, ServicePrincipalName)
        PasswordNeverExpires = (Get-ADUser -Filter { PasswordNeverExpires -eq $true -and Enabled -eq $true } -ErrorAction SilentlyContinue |
                        Select-Object -First 100 SamAccountName)
    }
}

#endregion

#region ---------------------------------------------------------------- Group Policy

Write-Host "[ Group Policy ]" -ForegroundColor Cyan

Invoke-Collector -Name 'GPO inventory and UNC path extraction' -Key 'GroupPolicy' `
    -Precondition { (Test-ModulePresent 'GroupPolicy') } `
    -SkipReason 'GroupPolicy module not present (install RSAT-GP or run from a DC)' -Body {

    Import-Module GroupPolicy -ErrorAction Stop
    $gpoDir = Join-Path $rawDir 'gpo'
    New-Item -ItemType Directory -Path $gpoDir -Force | Out-Null

    $uncRegex = '\\\\[A-Za-z0-9\.\-_]+\\[^\s"''<>|]+'
    $summary  = New-Object System.Collections.ArrayList

    foreach ($gpo in (Get-GPO -All)) {
        $xml = Get-GPOReport -Guid $gpo.Id -ReportType Xml
        $safeName = ($gpo.DisplayName -replace '[\\/:*?"<>|]', '_')
        $xml | Out-File (Join-Path $gpoDir "$safeName.xml") -Encoding UTF8

        $doc = [xml]$xml

        $links = @($doc.SelectNodes("//*[local-name()='LinksTo']") |
                   ForEach-Object { $_.SOMPath })

        # Typed extraction using local-name() to sidestep GPO report namespaces
        $drives = @($doc.SelectNodes("//*[local-name()='Drive']") | ForEach-Object {
            [PSCustomObject]@{
                Letter = $_.Properties.letter
                Path   = $_.Properties.path
                Action = $_.Properties.action
                Label  = $_.Properties.label
            }})

        $printers = @($doc.SelectNodes("//*[local-name()='SharedPrinter']") | ForEach-Object {
            [PSCustomObject]@{
                Name    = $_.name
                Path    = $_.Properties.path
                Action  = $_.Properties.action
                Default = $_.Properties.default
            }})

        $folderRedir = @($doc.SelectNodes("//*[local-name()='Folder']") | ForEach-Object {
            [PSCustomObject]@{
                Id   = $_.Id
                Path = $_.Location.DestinationPath
            }} | Where-Object Path)

        $scripts = @($doc.SelectNodes("//*[local-name()='Script']") | ForEach-Object {
            [PSCustomObject]@{
                Command = $_.Command
                Type    = $_.Type
            }})

        $tasks = @($doc.SelectNodes("//*[local-name()='TaskV2' or local-name()='Task']") | ForEach-Object {
            [PSCustomObject]@{ Name = $_.name }})

        $msi = @($doc.SelectNodes("//*[local-name()='MsiApplication']") | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; Path = $_.Path }})

        $uncPaths = @([regex]::Matches($xml, $uncRegex) |
                      ForEach-Object { $_.Value } | Sort-Object -Unique)

        $matchedPaths = @()
        foreach ($u in $uncPaths) {
            $m = Test-HostReference -Text $u
            if ($m) {
                $matchedPaths += $u
                Add-Reference -SourceType 'Group Policy' -Location $gpo.DisplayName `
                    -Value $u -MatchedOn $m -Severity 'High' `
                    -Remediation 'Repoint the GPO preference to the new server, or rely on the carried-over alias and IP.'
            }
        }

        [void]$summary.Add([PSCustomObject]@{
            Name             = $gpo.DisplayName
            Id               = $gpo.Id.ToString()
            GpoStatus        = $gpo.GpoStatus.ToString()
            Created          = $gpo.CreationTime
            Modified         = $gpo.ModificationTime
            UserVersion      = $gpo.User.DSVersion
            ComputerVersion  = $gpo.Computer.DSVersion
            WmiFilter        = $gpo.WmiFilter.Name
            LinkedTo         = $links
            IsLinked         = ($links.Count -gt 0)
            DriveMaps        = $drives
            PrinterMaps      = $printers
            FolderRedirection= $folderRedir
            Scripts          = $scripts
            ScheduledTasks   = $tasks
            SoftwareInstall  = $msi
            AllUncPaths      = $uncPaths
            UncPathsReferencingThisServer = $matchedPaths
        })
    }
    $summary
}

Invoke-Collector -Name 'SYSVOL logon script contents' -Key 'SysvolScripts' `
    -Precondition { $cs.Domain -and $cs.Domain -ne 'WORKGROUP' } -Body {

    $dom = $cs.Domain
    $files = @()
    $netlogon = "\\$dom\NETLOGON"
    if (Test-Path $netlogon) {
        $files += @(Get-ChildItem -Path $netlogon -Recurse -File -Include *.bat,*.cmd,*.vbs,*.ps1,*.kix -ErrorAction SilentlyContinue)
    }
    $policies = "\\$dom\SYSVOL\$dom\Policies"
    if (Test-Path $policies) {
        # GPO startup/shutdown/logon/logoff scripts live under <GPO>\Machine|User\Scripts
        $files += @(Get-ChildItem -Path $policies -Recurse -File -Include *.bat,*.cmd,*.vbs,*.ps1,*.kix -ErrorAction SilentlyContinue |
                    Where-Object { $_.FullName -match '\\Scripts\\' })
    }
    if ($files.Count -eq 0) { return $null }

    $files |
        ForEach-Object {
            $content = $null
            if ($_.Length -lt 512KB) { $content = [IO.File]::ReadAllText($_.FullName) }
            $m = Test-HostReference -Text $content
            if ($m) {
                Add-Reference -SourceType 'Logon script' -Location $_.FullName `
                    -Value 'Script body references this server' -MatchedOn $m -Severity 'High' `
                    -Remediation 'Update the script path or confirm the alias covers it. Test with a real user account, not an admin account.'
            }
            [PSCustomObject]@{
                Path          = $_.FullName
                SizeBytes     = $_.Length
                LastWriteTime = $_.LastWriteTime
                ReferencesThisServer = [bool]$m
                MatchedOn     = $m
                Content       = [string]$content
            }
        }
}

#endregion

#region ---------------------------------------------------------------- DNS and DHCP

Write-Host "[ DNS and DHCP ]" -ForegroundColor Cyan

Invoke-Collector -Name 'DNS zones, forwarders and records pointing here' -Key 'Dns' `
    -Precondition { (Get-Service DNS -ErrorAction SilentlyContinue) -and (Test-ModulePresent 'DnsServer') } `
    -SkipReason 'DNS Server role not present' -Body {

    Import-Module DnsServer -ErrorAction Stop
    $zones = Get-DnsServerZone -ErrorAction SilentlyContinue |
        Select-Object ZoneName, ZoneType, IsDsIntegrated, IsReverseLookupZone,
                      DynamicUpdate, ReplicationScope, IsAutoCreated

    $pointingHere = New-Object System.Collections.ArrayList
    foreach ($z in ($zones | Where-Object { -not $_.IsAutoCreated })) {
        $records = Get-DnsServerResourceRecord -ZoneName $z.ZoneName -ErrorAction SilentlyContinue
        foreach ($r in $records) {
            $data = switch ($r.RecordType) {
                'A'     { $r.RecordData.IPv4Address.IPAddressToString }
                'CNAME' { $r.RecordData.HostNameAlias }
                'SRV'   { $r.RecordData.DomainName }
                'NS'    { $r.RecordData.NameServer }
                'MX'    { $r.RecordData.MailExchange }
                'PTR'   { $r.RecordData.PtrDomainName }
                default { $null }
            }
            $m = Test-HostReference -Text $data
            if ($m) {
                [void]$pointingHere.Add([PSCustomObject]@{
                    Zone = $z.ZoneName; Name = $r.HostName; Type = $r.RecordType
                    Data = $data; MatchedOn = $m; TTL = $r.TimeToLive
                })
                $sev = if ($r.RecordType -in 'CNAME','SRV') { 'High' } else { 'Medium' }
                Add-Reference -SourceType "DNS $($r.RecordType) record" `
                    -Location ("{0} in {1}" -f $r.HostName, $z.ZoneName) `
                    -Value $data -MatchedOn $m -Severity $sev `
                    -Remediation 'Repoint or recreate on the new server. Watch client-side DNS caching and record TTL.'
            }
        }
    }

    [PSCustomObject]@{
        Zones            = $zones
        Forwarders       = (Get-DnsServerForwarder -ErrorAction SilentlyContinue | Select-Object IPAddress, UseRootHint, Timeout)
        ConditionalFwd   = (Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object ZoneType -eq 'Forwarder' |
                            Select-Object ZoneName, MasterServers)
        Scavenging       = (Get-DnsServerScavenging -ErrorAction SilentlyContinue)
        RecordsPointingHere = $pointingHere
    }
}

Invoke-Collector -Name 'DHCP scopes, options, reservations and failover' -Key 'Dhcp' `
    -Precondition { (Get-Service DHCPServer -ErrorAction SilentlyContinue) } `
    -SkipReason 'DHCP Server role not present' -Body {

    # netsh export: the v1 toolkit's format, kept as a second artifact (and the only one
    # available if the DhcpServer module is missing). Read-only against the running service.
    & netsh.exe dhcp server export (Join-Path $rawDir 'dhcp-netsh-export.txt') all 2>&1 |
        Out-File (Join-Path $rawDir 'dhcp-netsh-export.log') -Encoding UTF8

    if (-not (Test-ModulePresent 'DhcpServer')) {
        return [PSCustomObject]@{ Note = 'DhcpServer module missing: only raw\dhcp-netsh-export.txt was produced. Install RSAT-DHCP for full detail.' }
    }
    Import-Module DhcpServer -ErrorAction Stop

    # Native export for Import-DhcpServer on the destination.
    try {
        Export-DhcpServer -File (Join-Path $rawDir 'dhcp-export.xml') -Leases -Force -ErrorAction Stop
    } catch {
        Write-Host ("  [!] Export-DhcpServer failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }

    $scopes = Get-DhcpServerv4Scope -ErrorAction SilentlyContinue
    $detail = foreach ($s in $scopes) {
        $leases = 'Not collected'
        if ($IncludeDhcpLeases) {
            $leases = Get-DhcpServerv4Lease -ScopeId $s.ScopeId -ErrorAction SilentlyContinue |
                      Select-Object IPAddress, HostName, ClientId, AddressState, LeaseExpiryTime
        }

        $opts = Get-DhcpServerv4OptionValue -ScopeId $s.ScopeId -ErrorAction SilentlyContinue |
                Select-Object OptionId, Name, Value
        foreach ($o in $opts) {
            if ($o.OptionId -in 6, 44, 43, 66, 150) {
                $m = Test-HostReference -Text ($o.Value -join ' ')
                if ($m) {
                    Add-Reference -SourceType "DHCP option $($o.OptionId) ($($o.Name))" `
                        -Location ("Scope {0}" -f $s.ScopeId) -Value ($o.Value -join ', ') -MatchedOn $m `
                        -Severity 'High' -Remediation 'Update the scope option on the new DHCP server before activating the scope.'
                }
            }
        }
        [PSCustomObject]@{
            ScopeId      = $s.ScopeId.IPAddressToString
            Name         = $s.Name
            StartRange   = $s.StartRange.IPAddressToString
            EndRange     = $s.EndRange.IPAddressToString
            SubnetMask   = $s.SubnetMask.IPAddressToString
            State        = $s.State
            LeaseDuration= $s.LeaseDuration.ToString()
            Options      = $opts
            Reservations = (Get-DhcpServerv4Reservation -ScopeId $s.ScopeId -ErrorAction SilentlyContinue |
                            Select-Object IPAddress, ClientId, Name, Description)
            Exclusions   = (Get-DhcpServerv4ExclusionRange -ScopeId $s.ScopeId -ErrorAction SilentlyContinue |
                            Select-Object StartRange, EndRange)
            Statistics   = (Get-DhcpServerv4ScopeStatistics -ScopeId $s.ScopeId -ErrorAction SilentlyContinue |
                            Select-Object AddressesFree, AddressesInUse, PercentageInUse)
            Leases       = $leases
        }
    }

    [PSCustomObject]@{
        ServerOptions = (Get-DhcpServerv4OptionValue -ErrorAction SilentlyContinue | Select-Object OptionId, Name, Value)
        Scopes        = $detail
        Failover      = (Get-DhcpServerv4Failover -ErrorAction SilentlyContinue |
                         Select-Object Name, PartnerServer, Mode, State, LoadBalancePercent)
        Policies      = (Get-DhcpServerv4Policy -ErrorAction SilentlyContinue | Select-Object Name, Enabled, ProcessingOrder)
        Authorized    = (Get-DhcpServerInDC -ErrorAction SilentlyContinue | Select-Object IPAddress, DnsName)
        DnsCredential = (Get-DhcpServerDnsCredential -ErrorAction SilentlyContinue | Select-Object UserName, DomainName)
    }
}


Invoke-Collector -Name 'Used and free IP inventory (DHCP, DNS, ARP - no ping sweep)' -Key 'IpInventory' -Body {
    # Replaces the v1 ping sweep, which tripped security tooling and missed hosts that drop ICMP.
    # Free ranges are CANDIDATES: powered-off statics are invisible here, so cross-check IT Glue.
    function ConvertTo-UInt32Ip([string]$ip) {
        $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes(); [array]::Reverse($b); [BitConverter]::ToUInt32($b, 0)
    }
    function ConvertFrom-UInt32Ip([uint32]$n) {
        $b = [BitConverter]::GetBytes($n); [array]::Reverse($b); (New-Object System.Net.IPAddress (,$b)).IPAddressToString
    }
    $used = @{}
    $add = {
        param($ip, $src, $name, $mac)
        if (-not $ip -or $ip -notmatch '^\d+\.\d+\.\d+\.\d+$') { return }
        if (-not $used.ContainsKey($ip)) { $used[$ip] = [ordered]@{ IPAddress = $ip; Sources = @(); Names = @(); MAC = $null } }
        if ($used[$ip].Sources -notcontains $src) { $used[$ip].Sources += $src }
        if ($name -and $used[$ip].Names -notcontains $name) { $used[$ip].Names += $name }
        if ($mac -and -not $used[$ip].MAC) { $used[$ip].MAC = $mac }
    }

    $subnets = @{}
    foreach ($a in @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' })) {
        & $add $a.IPAddress 'This server' $env:COMPUTERNAME $null
        $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $a.PrefixLength))
        $net = (ConvertTo-UInt32Ip $a.IPAddress) -band $mask
        $subnets[("{0}/{1}" -f (ConvertFrom-UInt32Ip $net), $a.PrefixLength)] = $a.PrefixLength
    }

    $dynamicRanges = @()
    if ((Get-Service DHCPServer -ErrorAction SilentlyContinue) -and (Test-ModulePresent 'DhcpServer')) {
        Import-Module DhcpServer -ErrorAction SilentlyContinue
        foreach ($s in @(Get-DhcpServerv4Scope -ErrorAction SilentlyContinue)) {
            $pl = 0; foreach ($o in $s.SubnetMask.GetAddressBytes()) { $pl += ([Convert]::ToString($o, 2) -replace '0','').Length }
            $subnets[("{0}/{1}" -f $s.ScopeId.IPAddressToString, $pl)] = $pl
            $dynamicRanges += ,@((ConvertTo-UInt32Ip $s.StartRange.IPAddressToString), (ConvertTo-UInt32Ip $s.EndRange.IPAddressToString))
            foreach ($l in @(Get-DhcpServerv4Lease -ScopeId $s.ScopeId -ErrorAction SilentlyContinue)) { & $add $l.IPAddress.IPAddressToString 'DHCP lease' $l.HostName $l.ClientId }
            foreach ($r in @(Get-DhcpServerv4Reservation -ScopeId $s.ScopeId -ErrorAction SilentlyContinue)) { & $add $r.IPAddress.IPAddressToString 'DHCP reservation' $r.Name $r.ClientId }
        }
    }
    if ((Get-Service DNS -ErrorAction SilentlyContinue) -and (Test-ModulePresent 'DnsServer')) {
        Import-Module DnsServer -ErrorAction SilentlyContinue
        foreach ($z in @(Get-DnsServerZone -ErrorAction SilentlyContinue | Where-Object { -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and $_.ZoneType -ne 'Forwarder' })) {
            foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -RRType A -ErrorAction SilentlyContinue)) {
                $n = $r.HostName; if ($n -eq '@') { $n = $z.ZoneName } elseif ($n -notlike '*.*') { $n = "$n.$($z.ZoneName)" }
                & $add $r.RecordData.IPv4Address.IPAddressToString 'DNS A' $n $null
            }
        }
    }
    if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
        foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                         Where-Object { "$($_.State)" -notin 'Unreachable','Incomplete','Permanent' -and $_.IPAddress -notmatch '^(224\.|239\.|255\.)' })) {
            & $add $n.IPAddress 'ARP/neighbor' $null ($n.LinkLayerAddress -replace '-',':')
        }
    }

    $usedRows = @($used.Values | ForEach-Object {
        [PSCustomObject]@{ IPAddress = $_.IPAddress; Sources = ($_.Sources -join ', '); Names = ($_.Names -join ', '); MAC = $_.MAC }
    } | Sort-Object { ConvertTo-UInt32Ip $_.IPAddress })

    $free = New-Object System.Collections.ArrayList
    foreach ($sn in $subnets.Keys) {
        $pl = $subnets[$sn]
        if ($pl -lt 22 -or $pl -gt 30) { continue }   # keep the walk bounded (max 1022 hosts per subnet)
        $netU = ConvertTo-UInt32Ip ($sn.Split('/')[0])
        $size = [uint32][math]::Pow(2, 32 - $pl)
        $runStart = $null; $runEnd = $null
        for ($u = $netU + 1; $u -lt ($netU + $size - 1); $u++) {
            $ip = ConvertFrom-UInt32Ip ([uint32]$u)
            $inDyn = $false
            foreach ($dr in $dynamicRanges) { if ($u -ge $dr[0] -and $u -le $dr[1]) { $inDyn = $true; break } }
            $isFree = (-not $used.ContainsKey($ip)) -and (-not $inDyn)
            if ($isFree) { if ($null -eq $runStart) { $runStart = $u }; $runEnd = $u }
            if ((-not $isFree -or $u -eq ($netU + $size - 2)) -and $null -ne $runStart) {
                [void]$free.Add([PSCustomObject]@{ Subnet = $sn; Start = (ConvertFrom-UInt32Ip ([uint32]$runStart)); End = (ConvertFrom-UInt32Ip ([uint32]$runEnd)); Count = ($runEnd - $runStart + 1) })
                $runStart = $null; $runEnd = $null
            }
        }
    }

    [PSCustomObject]@{
        Subnets          = @($subnets.Keys)
        DhcpDynamicRanges= @($dynamicRanges | ForEach-Object { '{0} - {1}' -f (ConvertFrom-UInt32Ip ([uint32]$_[0])), (ConvertFrom-UInt32Ip ([uint32]$_[1])) })
        Used             = $usedRows
        FreeRanges       = @($free)
        Note             = 'Free = not seen in DHCP leases/reservations, DNS A records or the ARP cache, and outside DHCP dynamic ranges. Powered-off static devices are invisible: confirm against IT Glue before assigning.'
    }
}

#endregion

#region ---------------------------------------------------------------- File services

Write-Host "[ File services ]" -ForegroundColor Cyan

Invoke-Collector -Name 'SMB shares, permissions and live sessions' -Key 'Shares' -Body {
    $shares = Get-SmbShare -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin 'ADMIN$','IPC$' -and $_.Name -notmatch '^[A-Z]\$$' -and "$($_.ShareType)" -notmatch 'PrintQueue|Device|IPC' }

    $sizes = @{}
    if ($IncludeFileScan) {
        $paths = @($shares | Where-Object { $_.Path -and (Test-Path -LiteralPath $_.Path) } | ForEach-Object { $_.Path } | Select-Object -Unique)
        Write-Host ("      sizing {0} share path(s) with robocopy /L, 4 at a time" -f $paths.Count) -ForegroundColor DarkGray
        $sizeJobs = Invoke-KitParallel -InputObject $paths -Throttle 4 -ScriptBlock {
            param($p)
            $out = & robocopy.exe $p NULL /L /E /NJH /BYTES /NFL /NDL /NC /NP /R:0 /W:0 /XJ 2>$null
            $f = $null; $b = $null; $d = $null
            foreach ($line in $out) {
                if ($line -match '^\s*Dirs\s*:\s+(\d+)')  { $d = [int64]$Matches[1] }
                if ($line -match '^\s*Files\s*:\s+(\d+)') { $f = [int64]$Matches[1] }
                if ($line -match '^\s*Bytes\s*:\s+(\d+)') { $b = [int64]$Matches[1] }
            }
            $gb = 0; if ($b) { $gb = [math]::Round($b / 1GB, 2) }
            New-Object PSObject -Property ([ordered]@{ Directories = $d; Files = $f; Bytes = $b; GB = $gb })
        }
        foreach ($j in $sizeJobs) { $sizes[$j.Item] = @($j.Result)[0] }
    }

    $detail = foreach ($s in $shares) {
        $ntfs = $null
        try {
            $acl = Get-Acl -LiteralPath $s.Path -ErrorAction Stop
            $ntfs = $acl.Access | Select-Object IdentityReference, FileSystemRights, AccessControlType, IsInherited
        } catch { }

        $owner = $null
        try { $owner = (Get-Acl -LiteralPath $s.Path -ErrorAction Stop).Owner } catch { }

        $size = $null
        if ($s.Path -and $sizes.ContainsKey($s.Path)) { $size = $sizes[$s.Path] }

        $aclSummary = $null
        if ($s.Path -and (Test-Path -LiteralPath $s.Path) -and "$($s.ShareType)" -notmatch 'PrintQueue') {
            $aclSummary = Get-AclSummary -Path $s.Path -Depth $AclDepth
            $broken = @($aclSummary | Where-Object { $_.Level -gt 0 -and ($_.InheritanceDisabled -or $_.ExplicitAces -gt 0) })
            if ($broken.Count -gt 0) {
                Add-Reference -SourceType 'NTFS permissions' -Location ("Share {0}" -f $s.Name) `
                    -Value ("{0} folder(s) within {1} levels have explicit ACEs or inheritance disabled" -f $broken.Count, $AclDepth) `
                    -Severity 'Medium' -Remediation 'Robocopy /COPYALL carries these, but consolidation or re-permissioning will not. Review csv\ntfs-acls.csv before changing the folder layout.'
            }
        }

        [PSCustomObject]@{
            Name              = $s.Name
            Path              = $s.Path
            Description       = $s.Description
            ShareType         = $s.ShareType.ToString()
            FolderEnumerationMode = $s.FolderEnumerationMode.ToString()   # AccessBased or Unrestricted
            CachingMode       = $s.CachingMode.ToString()
            EncryptData       = $s.EncryptData
            ContinuouslyAvailable = $s.ContinuouslyAvailable
            SharePermissions  = (Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue |
                                 Select-Object AccountName, AccessRight, AccessControlType)
            NtfsPermissions   = $ntfs
            Owner             = $owner
            Size              = $size
            AclSummary        = $aclSummary
        }
    }

    $sessions = Get-SmbSession -ErrorAction SilentlyContinue |
        Select-Object ClientComputerName, ClientUserName, NumOpens, SecondsIdle, Dialect

    $openFiles = Get-SmbOpenFile -ErrorAction SilentlyContinue |
        Select-Object ClientComputerName, ClientUserName, Path, ShareRelativePath, Locks

    [PSCustomObject]@{
        Shares            = $detail
        DefaultAdminShares= (Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\$$' } | Select-Object Name, Path)
        ActiveSessions    = $sessions
        OpenFiles         = $openFiles
        UniqueClients     = ($sessions | Select-Object -ExpandProperty ClientComputerName -Unique)
        UniqueUsers       = ($sessions | Select-Object -ExpandProperty ClientUserName -Unique)
    }
}

Invoke-Collector -Name 'Long path detection inside shares' -Key 'LongPaths' `
    -Precondition { $IncludeLongPathScan } -SkipReason 'IncludeLongPathScan not specified' -Body {

    $results = New-Object System.Collections.ArrayList
    foreach ($s in ($Kit.Data['Shares'].Shares)) {
        if (-not $s.Path -or -not (Test-Path -LiteralPath $s.Path)) { continue }
        foreach ($p in (Get-RobocopyLongPaths -Path $s.Path -Threshold 255 -Max 500)) {
            [void]$results.Add([PSCustomObject]@{ Share = $s.Name; Length = $p.Length; FullName = $p })
        }
    }
    if ($results.Count -gt 0) {
        Add-Reference -SourceType 'File system' -Location 'Shares' `
            -Value ("{0} paths exceed 255 characters" -f $results.Count) -Severity 'Medium' `
            -Remediation 'Robocopy handles these, but verify the destination volume and any backup agent do too. Consider shortening during the move.'
    }
    $results
}

Invoke-Collector -Name 'DFS namespaces and replication' -Key 'Dfs' `
    -Precondition { (Test-ModulePresent 'DFSN') -or (Test-ModulePresent 'DFSR') } `
    -SkipReason 'DFS roles not installed' -Body {

    $namespaces = $null; $replication = $null
    if (Test-ModulePresent 'DFSN') {
        Import-Module DFSN -ErrorAction SilentlyContinue
        $roots = Get-DfsnRoot -ErrorAction SilentlyContinue
        $namespaces = foreach ($r in $roots) {
            $folders = Get-DfsnFolder -Path "$($r.Path)\*" -ErrorAction SilentlyContinue
            [PSCustomObject]@{
                Path    = $r.Path
                Type    = $r.Type.ToString()
                State   = $r.State.ToString()
                Targets = (Get-DfsnRootTarget -Path $r.Path -ErrorAction SilentlyContinue | Select-Object TargetPath, State)
                Folders = foreach ($f in $folders) {
                    [PSCustomObject]@{
                        Path    = $f.Path
                        Targets = (Get-DfsnFolderTarget -Path $f.Path -ErrorAction SilentlyContinue |
                                   Select-Object TargetPath, State, ReferralPriorityClass)
                    }
                }
            }
        }
    }
    if (Test-ModulePresent 'DFSR') {
        Import-Module DFSR -ErrorAction SilentlyContinue
        $replication = [PSCustomObject]@{
            Groups           = (Get-DfsReplicationGroup -ErrorAction SilentlyContinue | Select-Object GroupName, State)
            ReplicatedFolders= (Get-DfsReplicatedFolder -ErrorAction SilentlyContinue | Select-Object GroupName, FolderName, State)
            Members          = (Get-DfsrMember -ErrorAction SilentlyContinue | Select-Object GroupName, ComputerName)
            Backlog          = @(Get-DfsrConnection -ErrorAction SilentlyContinue | ForEach-Object {
                                    $c = $_
                                    foreach ($f in @(Get-DfsReplicatedFolder -GroupName $c.GroupName -ErrorAction SilentlyContinue)) {
                                        $n = $null
                                        try { $n = @(Get-DfsrBacklog -GroupName $c.GroupName -FolderName $f.FolderName -SourceComputerName $c.SourceComputerName -DestinationComputerName $c.DestinationComputerName -ErrorAction Stop).Count }
                                        catch { $n = "error: $($_.Exception.Message)" }
                                        [PSCustomObject]@{ Group = $c.GroupName; Folder = $f.FolderName; From = $c.SourceComputerName; To = $c.DestinationComputerName
                                                           BacklogListed = $n; Note = 'Get-DfsrBacklog lists at most 100 files; 100 means at least 100' }
                                    } })
        }
    }
    [PSCustomObject]@{ Namespaces = $namespaces; Replication = $replication }
}

Invoke-Collector -Name 'FSRM quotas, screens and shadow copy schedule' -Key 'Fsrm' `
    -Precondition { (Get-Service SrmSvc -ErrorAction SilentlyContinue) } `
    -SkipReason 'File Server Resource Manager not installed' -Body {
    [PSCustomObject]@{
        Quotas      = (Get-FsrmQuota -ErrorAction SilentlyContinue | Select-Object Path, Size, SoftLimit, Template)
        FileScreens = (Get-FsrmFileScreen -ErrorAction SilentlyContinue | Select-Object Path, Template, IncludeGroup)
        FileGroups  = (Get-FsrmFileGroup -ErrorAction SilentlyContinue | Select-Object Name, IncludePattern)
    }
}

#endregion

#region ---------------------------------------------------------------- Print services

Write-Host "[ Print services ]" -ForegroundColor Cyan

Invoke-Collector -Name 'Printers, drivers and ports' -Key 'Print' `
    -Precondition { (Get-Service Spooler -ErrorAction SilentlyContinue).Status -eq 'Running' -and
                    @(Get-Printer -ErrorAction SilentlyContinue).Count -gt 0 } `
    -SkipReason 'Spooler not running or no printers defined' -Body {

    # printbrm backup is read-only against the source and is the supported migration artifact
    $brmFile = Join-Path $rawDir 'printers.printerExport'
    $brmPath = "$env:SystemRoot\System32\spool\tools\printbrm.exe"
    if (Test-Path $brmPath) {
        & $brmPath -b -s "\\$env:COMPUTERNAME" -f $brmFile 2>&1 |
            Out-File (Join-Path $rawDir 'printbrm.log') -Encoding UTF8
    }

    $brmResult = 'printbrm export failed - see printbrm.log'
    if (Test-Path $brmFile) { $brmResult = $brmFile }

    $printers = Get-Printer -ErrorAction SilentlyContinue |
        Select-Object Name, ShareName, Shared, Published, DriverName, PortName,
                      PrintProcessor, Location, Comment, Type, DeviceType

    foreach ($p in ($printers | Where-Object Shared)) {
        Add-Reference -SourceType 'Shared printer' -Location ("\\{0}\{1}" -f $env:COMPUTERNAME, $p.ShareName) `
            -Value $p.Name -MatchedOn $Kit.Identity.NetBIOS -Severity 'High' `
            -Remediation 'Clients hold the UNC path in their profile. Verify the alias resolves or plan a remap via GPO preference with Replace action.'
    }

    # Get-Printer -Full (and PermissionSDDL) arrived with Server 2016. On 2012 R2 the
    # printbrm export still carries the security descriptors, so nothing is lost.
    $hasFull = Test-CmdletParameter -Cmdlet 'Get-Printer' -Parameter 'Full'
    $perms = foreach ($p in $printers) {
        if ($hasFull) {
            try {
                [PSCustomObject]@{
                    Printer = $p.Name
                    Sddl    = (Get-Printer -Name $p.Name -Full -ErrorAction Stop).PermissionSDDL
                }
            } catch { }
        }
        else {
            [PSCustomObject]@{
                Printer = $p.Name
                Sddl    = 'Not available on this OS. Security descriptors are inside the printbrm export.'
            }
        }
    }

    [PSCustomObject]@{
        Printers   = $printers
        Drivers    = (Get-PrinterDriver -ErrorAction SilentlyContinue |
                      Select-Object Name, Manufacturer, DriverVersion, PrinterEnvironment, MajorVersion)
        Ports      = (Get-PrinterPort -ErrorAction SilentlyContinue |
                      Select-Object Name, Description, PrinterHostAddress, PortNumber, Protocol, SNMPEnabled)
        Permissions= $perms
        BackupFile = $brmResult
    }
}

#endregion

#region ---------------------------------------------------------------- Applications

Write-Host "[ Applications and services ]" -ForegroundColor Cyan

Invoke-Collector -Name 'Installed applications' -Key 'Applications' -Body {
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $apps = foreach ($p in $paths) { Get-RegistryUninstall -Path $p }
    $apps | Sort-Object Name -Unique
}

Invoke-Collector -Name 'Services with logon accounts and binary paths' -Key 'Services' -Body {
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
        $isThirdParty = $_.PathName -and ($_.PathName -notmatch [regex]::Escape($env:SystemRoot))
        $isDomainAcct = $_.StartName -and ($_.StartName -notmatch '^(LocalSystem|NT AUTHORITY|NT Service)')

        if ($isDomainAcct -and $_.State -eq 'Running') {
            Add-Reference -SourceType 'Service account' -Location $_.Name `
                -Value $_.StartName -Severity 'High' `
                -Remediation 'This service runs as a named account. Confirm the password, SPN and any Log on as a service right on the destination.'
        }

        [PSCustomObject]@{
            Name         = $_.Name
            DisplayName  = $_.DisplayName
            State        = $_.State
            StartMode    = $_.StartMode
            StartName    = $_.StartName
            PathName     = $_.PathName
            Description  = $_.Description
            ThirdParty   = $isThirdParty
            NamedAccount = $isDomainAcct
        }
    } | Sort-Object ThirdParty -Descending
}

Invoke-Collector -Name 'Scheduled tasks' -Key 'ScheduledTasks' -Body {
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } |
        ForEach-Object {
            $info    = Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue
            $actions = @($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" })
            $m = Test-HostReference -Text ($actions -join ' ')
            if ($m) {
                Add-Reference -SourceType 'Scheduled task' -Location ($_.TaskPath + $_.TaskName) `
                    -Value ($actions -join ' | ') -MatchedOn $m -Severity 'Medium' `
                    -Remediation 'Recreate on the destination. Export with Export-ScheduledTask and confirm the run-as account and stored password.'
            }
            [PSCustomObject]@{
                TaskName   = $_.TaskName
                TaskPath   = $_.TaskPath
                State      = $_.State.ToString()
                Author     = $_.Author
                RunAsUser  = $_.Principal.UserId
                RunLevel   = $_.Principal.RunLevel.ToString()
                LogonType  = $_.Principal.LogonType.ToString()
                Actions    = $actions
                Triggers   = @($_.Triggers | ForEach-Object { $_.CimClass.CimClassName })
                LastRunTime= $info.LastRunTime
                LastResult = $info.LastTaskResult
                NextRunTime= $info.NextRunTime
                ReferencesThisServer = $m
            }
        }
}

Invoke-Collector -Name 'IIS sites, bindings and application pools' -Key 'IIS' `
    -Precondition { Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp' } `
    -SkipReason 'IIS not installed' -Body {

    Import-Module WebAdministration -ErrorAction SilentlyContinue
    if (-not (Get-Command Get-Website -ErrorAction SilentlyContinue)) { return 'IIS detected but WebAdministration module unavailable' }

    $sites = Get-Website | ForEach-Object {
        $m = Test-HostReference -Text $_.physicalPath
        if ($m) {
            Add-Reference -SourceType 'IIS site' -Location $_.Name -Value $_.physicalPath -MatchedOn $m `
                -Severity 'High' -Remediation 'Site content lives on a UNC path. Verify the path and the connect-as identity on the destination.'
        }
        [PSCustomObject]@{
            Name         = $_.Name
            State        = $_.State
            PhysicalPath = $_.physicalPath
            AppPool      = $_.applicationPool
            Bindings     = @($_.bindings.Collection | ForEach-Object { $_.bindingInformation + ' (' + $_.protocol + ')' })
            LogPath      = $_.logFile.directory
        }
    }

    [PSCustomObject]@{
        Version   = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue).VersionString
        Sites     = $sites
        AppPools  = (Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue |
                     Select-Object Name, State, managedRuntimeVersion,
                                   @{n='Identity';e={$_.processModel.identityType}},
                                   @{n='UserName';e={$_.processModel.userName}})
        VirtualDirs = (Get-WebVirtualDirectory -ErrorAction SilentlyContinue |
                       Select-Object path, physicalPath, userName)
    }
}

Invoke-Collector -Name 'SQL Server instances' -Key 'SqlServer' `
    -Precondition { Test-Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' } `
    -SkipReason 'No SQL Server instance detected' -Body {

    $instances = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
    $names = $instances.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | Select-Object -ExpandProperty Name

    $detail = foreach ($n in $names) {
        $svcName = if ($n -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$n" }
        $svc = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue

        $dbs = $null
        if (Get-Command sqlcmd.exe -ErrorAction SilentlyContinue) {
            $target = if ($n -eq 'MSSQLSERVER') { '.' } else { ".\$n" }
            $dbs = & sqlcmd.exe -S $target -E -h -1 -W -Q `
                "SET NOCOUNT ON; SELECT CONVERT(nvarchar(128), d.name) COLLATE DATABASE_DEFAULT + N'|' + CONVERT(nvarchar(60), d.recovery_model_desc) COLLATE DATABASE_DEFAULT + N'|' + CONVERT(nvarchar(260), f.physical_name) COLLATE DATABASE_DEFAULT FROM sys.databases d JOIN sys.master_files f ON d.database_id = f.database_id;" 2>$null
        }

        Add-Reference -SourceType 'SQL Server' -Location $svcName -Value "Instance $n" -Severity 'Blocker' `
            -Remediation 'SQL cannot be robocopied. Plan backup/restore or detach/attach, confirm edition and licensing on the destination, and reconcile logins with sp_help_revlogin.'

        [PSCustomObject]@{
            InstanceName  = $n
            ServiceName   = $svcName
            ServiceAccount= $svc.StartName
            State         = $svc.State
            StartMode     = $svc.StartMode
            BinaryPath    = $svc.PathName
            Databases     = $dbs
        }
    }
    $detail
}

Invoke-Collector -Name 'ODBC data sources' -Key 'Odbc' -Body {
    Get-OdbcDsn -ErrorAction SilentlyContinue | ForEach-Object {
        $props = ($_.PropertyValue.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; '
        $m = Test-HostReference -Text $props
        if ($m) {
            Add-Reference -SourceType 'ODBC DSN' -Location $_.Name -Value $props -MatchedOn $m `
                -Severity 'High' -Remediation 'DSN points at this server. Client-side DSNs on workstations will need the same treatment.'
        }
        [PSCustomObject]@{
            Name = $_.Name; DsnType = $_.DsnType; Platform = $_.Platform
            DriverName = $_.DriverName; Properties = $props; ReferencesThisServer = $m
        }
    }
}

Invoke-Collector -Name 'Machine certificates' -Key 'Certificates' -Body {
    Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | ForEach-Object {
        $san = ($_.Extensions | Where-Object { $_.Oid.FriendlyName -eq 'Subject Alternative Name' } |
                ForEach-Object { $_.Format($false) }) -join '; '
        $m = Test-HostReference -Text ("{0} {1}" -f $_.Subject, $san)
        if ($m -and $_.NotAfter -gt (Get-Date)) {
            Add-Reference -SourceType 'Certificate' -Location ("LocalMachine\My {0}" -f $_.Thumbprint) -Value ("{0}; SAN {1}" -f $_.Subject, $san) `
                -MatchedOn $m -Severity 'Medium' `
                -Remediation 'A service on this server presents a certificate naming it (RDP, IIS, LDAPS, RD Gateway, VPN). Reissue or export with the key for the destination, and include the alias if the name is carried over.'
        }
        [PSCustomObject]@{
            Subject       = $_.Subject
            Issuer        = $_.Issuer
            NotAfter      = $_.NotAfter
            DaysRemaining = [math]::Round(($_.NotAfter - (Get-Date)).TotalDays)
            Thumbprint    = $_.Thumbprint
            HasPrivateKey = $_.HasPrivateKey
            SAN           = $san
            EKU           = ($_.EnhancedKeyUsageList | ForEach-Object { $_.FriendlyName }) -join ', '
        }
    }
}

Invoke-Collector -Name 'Local users, groups and administrators' -Key 'LocalAccounts' -Body {
    Get-LocalAccountsCompat
}

Invoke-Collector -Name 'Known MSP application fingerprints' -Key 'KnownApplications' -Body {
    # Applications that carry known migration effort. Extend this table as you meet new ones.
    $fingerprints = @(
        @{ Name='UniFi Network Controller'; Service='UniFi'; Effort='Backup .unf, restore on destination, repoint inform address via DNS A record or DHCP option 43.'; Severity='High' }
        @{ Name='Duo Authentication Proxy'; Service='DuoAuthProxy'; Effort='Install proxy, paste authproxy.cfg, add new host to the Duo connection, then remove the old host.'; Severity='High' }
        @{ Name='Entra Connect / Azure AD Connect'; Service='ADSync'; Effort='Export settings, install on destination, import, verify only one active sync engine. Second engine must stay in staging mode.'; Severity='Blocker' }
        @{ Name='Active Directory Certificate Services'; Service='CertSvc'; Effort='CA migration is a separate project. Backup CA, export keys, restore, reissue templates. Do not rename a CA host casually. Run Invoke-CADiscovery.ps1.'; Severity='Blocker' }
        @{ Name='Windows Server Update Services'; Service='WSUSService'; Effort='Rebuild rather than migrate unless the approval history matters.'; Severity='Medium' }
        @{ Name='QuickBooks Database Server Manager'; Service='QuickBooksDB'; Effort='Install matching year version, rescan folders, reissue the .ND files, confirm ports 8019 and 5637x.'; Severity='High' }
        @{ Name='Veeam Backup and Replication'; Service='VeeamBackupSvc'; Effort='Config backup and restore, or rebuild and rescan repositories. Verify licence rehost.'; Severity='High' }
        @{ Name='Hyper-V host role'; Service='vmms'; Effort='This server hosts VMs. Migration means moving guests, not files.'; Severity='Blocker' }
        @{ Name='Remote Desktop Session Host'; Service='TermService'; Feature='RDS-RD-Server'; Effort='RDS licensing, collections and UPD paths all move separately.'; Severity='High' }
        @{ Name='Print Spooler with shared queues'; Service='Spooler'; Effort='See print services section.'; Severity='Info' }
        @{ Name='Network Policy Server (RADIUS / NAP)'; Service='IAS'; Effort='RADIUS clients (firewalls, switches, APs) hold this server address and shared secrets. NAP was removed in Server 2016 and has no destination equivalent. Run Invoke-NpsDiscovery.ps1.'; Severity='High' }
        @{ Name='Windows Deployment Services'; Service='WDSServer'; Effort='Rebuild. Image store can be copied.'; Severity='Medium' }
        @{ Name='MSMQ'; Service='MSMQ'; Effort='Queue contents do not migrate cleanly. Drain before cutover.'; Severity='High' }
        @{ Name='Xerox / print management'; Service='XeroxPrint'; Effort='Vendor tooling. Check for a vendor migration path.'; Severity='Medium' }
    )

    $found = foreach ($f in $fingerprints) {
        $svc = Get-Service -Name $f.Service -ErrorAction SilentlyContinue
        # TermService exists on every server for admin RDP. Require the role where a Feature is named.
        if ($svc -and $f.Feature) {
            $feat = $null
            if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { $feat = Get-WindowsFeature -Name $f.Feature -ErrorAction SilentlyContinue }
            if (-not $feat -or -not $feat.Installed) { $svc = $null }
        }
        if ($svc) {
            Add-Reference -SourceType 'Hosted application' -Location $f.Name -Value $f.Effort `
                -Severity $f.Severity -Remediation $f.Effort
            [PSCustomObject]@{
                Application = $f.Name
                ServiceName = $f.Service
                Status      = $svc.Status.ToString()
                StartType   = (Get-ServiceStartTypeCompat -Name $f.Service)
                MigrationNote = $f.Effort
                Severity    = $f.Severity
            }
        }
    }
    $found
}

#endregion

#region ---------------------------------------------------------------- Consumers

Write-Host "[ Consumers and dependencies ]" -ForegroundColor Cyan

Invoke-Collector -Name 'Live connection sampling' -Key 'ConnectionSample' -Body {
    $samples = New-Object System.Collections.ArrayList
    $rounds  = if ($SampleMinutes -gt 0) { [math]::Max(1, [int]($SampleMinutes)) } else { 1 }

    for ($i = 0; $i -lt $rounds; $i++) {
        $ts = Get-Date
        $procs = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
        Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { $_.RemoteAddress -notin '127.0.0.1','::1' } |
            ForEach-Object {
                [void]$samples.Add([PSCustomObject]@{
                    Time = $ts; RemoteAddress = $_.RemoteAddress
                    LocalPort = $_.LocalPort; RemotePort = $_.RemotePort
                    Process = $procs[[int]$_.OwningProcess]
                })
            }
        Get-SmbSession -ErrorAction SilentlyContinue | ForEach-Object {
            [void]$samples.Add([PSCustomObject]@{
                Time = $ts; RemoteAddress = $_.ClientComputerName
                LocalPort = 445; RemotePort = $null; Process = "SMB:$($_.ClientUserName)"
            })
        }
        Write-Host ("      sample {0} of {1} at {2:HH:mm:ss}, {3} observations so far" -f ($i + 1), $rounds, (Get-Date), $samples.Count) -ForegroundColor DarkGray
        if ($rounds -gt 1 -and $i -lt ($rounds - 1)) { Start-Sleep -Seconds 60 }
    }

    [PSCustomObject]@{
        SampleMinutes  = $rounds
        TotalObservations = $samples.Count
        DistinctRemotes= ($samples | Group-Object RemoteAddress |
                          Sort-Object Count -Descending |
                          Select-Object @{n='Remote';e={$_.Name}}, Count,
                                        @{n='Ports';e={($_.Group.LocalPort | Sort-Object -Unique) -join ','}})
        Raw            = $samples
    }
}

Invoke-Collector -Name 'Inbound logon source analysis' -Key 'LogonSources' `
    -Precondition { $IncludeLogonAnalysis } -SkipReason 'IncludeLogonAnalysis not specified' -Body {

    $start = (Get-Date).AddDays(-$LogonAnalysisDays)
    $events = Get-WinEvent -FilterHashtable @{ LogName='Security'; Id=4624; StartTime=$start } -MaxEvents 20000 -ErrorAction SilentlyContinue

    $events | ForEach-Object {
        $x = [xml]$_.ToXml()
        $d = @{}
        $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
        [PSCustomObject]@{
            TargetUser = $d['TargetUserName']
            LogonType  = $d['LogonType']
            SourceIP   = $d['IpAddress']
            Workstation= $d['WorkstationName']
            Process    = $d['ProcessName']
        }
    } | Where-Object { $_.SourceIP -and $_.SourceIP -notin '-','127.0.0.1','::1' -and $_.TargetUser -notmatch '\$$' } |
      Group-Object SourceIP, TargetUser |
      Sort-Object Count -Descending |
      Select-Object -First 300 @{n='SourceAndUser';e={$_.Name}}, Count
}

#endregion

#region ---------------------------------------------------------------- Native exports (v1 compatible)

Write-Host '[ Native exports ]' -ForegroundColor Cyan

Invoke-Collector -Name 'Share registry key and net share (v1 fallback import path)' -Key 'NativeShareExport' -Body {
    $reg = Join-Path $rawDir 'lanmanserver-shares.reg'
    & reg.exe export 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares' $reg /y 2>&1 | Out-Null
    $netShare = Join-Path $rawDir 'net-share.txt'
    & net.exe share 2>&1 | Out-File $netShare -Encoding UTF8
    [PSCustomObject]@{
        RegistryExport = $(if (Test-Path $reg) { 'raw\lanmanserver-shares.reg' } else { 'reg export failed' })
        NetShare       = 'raw\net-share.txt'
        Note           = 'The registry key includes share-level security (Shares\Security). It does not carry NTFS permissions or data. New-MigrationArtifacts remaps its paths for the fallback import.'
    }
}

#endregion

#region ---------------------------------------------------------------- Reporting

Write-Host ''
Write-Host '[ Writing output ]' -ForegroundColor Cyan

$D = $Kit.Data

# ---- CSV sidecars. CSV cannot silently drop a section the way PS 4.0 JSON once did.
Write-Host '  CSV sidecars...' -ForegroundColor Gray
$csvJobs = [ordered]@{
    'shares'               = { @($D['Shares'].Shares | Select-Object Name, Path, Description, ShareType, FolderEnumerationMode, CachingMode, EncryptData, ContinuouslyAvailable, Owner,
                                @{n='SizeGB';e={$_.Size.GB}}, @{n='Files';e={$_.Size.Files}}, @{n='Directories';e={$_.Size.Directories}}) }
    'share-permissions'    = { foreach ($s in @($D['Shares'].Shares)) { foreach ($p in @($s.SharePermissions)) { if ($p) { New-Object PSObject -Property ([ordered]@{ Share = $s.Name; AccountName = $p.AccountName; AccessControlType = [string]$p.AccessControlType; AccessRight = [string]$p.AccessRight }) } } } }
    'ntfs-acls'            = { foreach ($s in @($D['Shares'].Shares)) { foreach ($a in @($s.AclSummary)) { if ($a) { New-Object PSObject -Property ([ordered]@{ Share = $s.Name; Path = $a.Path; Level = $a.Level; Owner = $a.Owner; InheritanceDisabled = $a.InheritanceDisabled; ExplicitAces = $a.ExplicitAces; Access = ($a.Access -join '; ') }) } } } }
    'smb-sessions'         = { @($D['Shares'].ActiveSessions) }
    'applications'         = { @($D['Applications']) }
    'services'             = { @($D['Services']) }
    'scheduled-tasks'      = { @($D['ScheduledTasks']) }
    'roles-features'       = { @($D['Roles']) }
    'volumes'              = { @($D['Storage'].Volumes) }
    'network-adapters'     = { @($D['Network'].IPConfiguration) }
    'listening-ports'      = { @($D['ListeningPorts']) }
    'printers'             = { @($D['Print'].Printers) }
    'printer-ports'        = { @($D['Print'].Ports) }
    'printer-drivers'      = { @($D['Print'].Drivers) }
    'dhcp-scopes'          = { @($D['Dhcp'].Scopes | Select-Object ScopeId, Name, StartRange, EndRange, SubnetMask, State, LeaseDuration) }
    'dhcp-reservations'    = { foreach ($s in @($D['Dhcp'].Scopes)) { foreach ($r in @($s.Reservations)) { if ($r) { New-Object PSObject -Property ([ordered]@{ ScopeId = $s.ScopeId; IPAddress = [string]$r.IPAddress; ClientId = $r.ClientId; Name = $r.Name; Description = $r.Description }) } } } }
    'dns-records-pointing-here' = { @($D['Dns'].RecordsPointingHere) }
    'ip-used'              = { @($D['IpInventory'].Used) }
    'ip-free-ranges'       = { @($D['IpInventory'].FreeRanges) }
    'gpo-drive-maps'       = { foreach ($g in @($D['GroupPolicy'])) { foreach ($m in @($g.DriveMaps)) { if ($m) { New-Object PSObject -Property ([ordered]@{ GPO = $g.Name; Linked = $g.IsLinked; Letter = $m.Letter; Path = $m.Path; Action = $m.Action; Label = $m.Label }) } } } }
    'gpo-printer-maps'     = { foreach ($g in @($D['GroupPolicy'])) { foreach ($m in @($g.PrinterMaps)) { if ($m) { New-Object PSObject -Property ([ordered]@{ GPO = $g.Name; Linked = $g.IsLinked; Name = $m.Name; Path = $m.Path; Action = $m.Action; Default = $m.Default }) } } } }
    'ad-user-paths'        = { @($D['AdUserPaths'].Detail) }
    'certificates'         = { @($D['Certificates']) }
    'local-administrators' = { @($D['LocalAccounts'].Administrators) }
    'known-applications'   = { @($D['KnownApplications']) }
    'references'           = { @($Kit.References) }
    'ledger'               = { @($Kit.Ledger) }
}
foreach ($k in $csvJobs.Keys) {
    try { Save-KitCsv -Name $k -Rows (& $csvJobs[$k]) } catch { Write-Host ("  [!] CSV {0}: {1}" -f $k, $_.Exception.Message) -ForegroundColor Yellow }
}

# ---- Ledger, references and metadata as sections
$meta = New-Object PSObject -Property ([ordered]@{
    KitVersion    = Get-KitVersion
    ScriptName    = 'Invoke-ServerDiscovery.ps1'
    CollectedAt   = (Get-Date).ToString('o')
    CollectedBy   = "$env:USERDOMAIN\$env:USERNAME"
    DurationMin   = [math]::Round(((Get-Date) - $Kit.StartedAt).TotalMinutes, 1)
    OSRelease     = $osInfo.Release
    PowerShell    = $osInfo.PSVersion
    Parameters    = New-Object PSObject -Property ([ordered]@{
        IncludeFileScan      = [bool]$IncludeFileScan
        IncludeLongPathScan  = [bool]$IncludeLongPathScan
        IncludeDhcpLeases    = [bool]$IncludeDhcpLeases
        IncludeLogonAnalysis = [bool]$IncludeLogonAnalysis
        LogonAnalysisDays    = $LogonAnalysisDays
        SampleMinutes        = $SampleMinutes
        AclDepth             = $AclDepth
        KerberosResultSize   = $KerberosResultSize
    })
})
[void](Save-KitSection -Key 'References' -Object $Kit.References)
[void](Save-KitSection -Key 'Meta' -Object $meta)

# ---- REFERENCES.md
Write-KitReferencesMd -Path (Join-Path $outDir 'REFERENCES.md')

# ---- SUMMARY.md
$sys = $D['System']
$hw  = $D['Hardware']
$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# Server discovery - $env:COMPUTERNAME")
[void]$md.AppendLine('')
[void]$md.AppendLine("Collected $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $env:USERDOMAIN\$env:USERNAME with Migration toolkit v$(Get-KitVersion).")
[void]$md.AppendLine('')
[void]$md.AppendLine('## Identity and platform')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Field | Value |')
[void]$md.AppendLine('|---|---|')
[void]$md.AppendLine("| FQDN | $($identity.FQDN) |")
[void]$md.AppendLine("| IPv4 | $($identity.IPv4 -join ', ') |")
[void]$md.AppendLine("| Aliases | $($identity.Aliases -join ', ') |")
[void]$md.AppendLine("| OS | $($sys.OSName) build $($sys.OSBuild).$($sys.UBR) (Server $($osInfo.Release)) |")
[void]$md.AppendLine("| Edition | $($sys.OSEdition) |")
[void]$md.AppendLine("| Licence | $($sys.LicenseStatus) via $($sys.LicenseChannel) |")
[void]$md.AppendLine("| Platform | $($hw.Platform) - $($hw.Manufacturer) $($hw.Model) |")
[void]$md.AppendLine("| Serial | $($hw.SerialNumber) |")
[void]$md.AppendLine("| CPU | $($hw.Sockets) x $($hw.CPUModel) ($($hw.PhysicalCores) cores / $($hw.LogicalProcessors) logical) |")
[void]$md.AppendLine("| RAM | $($hw.MemoryGB) GB |")
[void]$md.AppendLine("| BMC | $(if ($hw.BMC) { "$($hw.BMC.IPAddress) ($($hw.BMC.MACAddress))" } else { 'not visible from Windows' }) |")
[void]$md.AppendLine("| Domain controller | $($sys.IsDomainController) |")
[void]$md.AppendLine("| PowerShell | $($osInfo.PSVersion) |")
[void]$md.AppendLine("| Uptime | $($sys.UptimeDays) days |")
[void]$md.AppendLine("| Pending reboot | $($sys.PendingReboot) |")
[void]$md.AppendLine('')

if ($D['AdTopology']) {
    $ad = $D['AdTopology']
    [void]$md.AppendLine('## Active Directory')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Field | Value |')
    [void]$md.AppendLine('|---|---|')
    [void]$md.AppendLine("| Forest functional level | $($ad.ForestFunctionalLevel) |")
    [void]$md.AppendLine("| Domain functional level | $($ad.DomainFunctionalLevel) |")
    [void]$md.AppendLine("| Schema | $($ad.SchemaVersion) ($($ad.SchemaVersionName)) |")
    [void]$md.AppendLine("| SYSVOL engine | $($D['AdHealth'].SysvolEngine) |")
    [void]$md.AppendLine("| Recycle bin | $($ad.RecycleBinEnabled) |")
    [void]$md.AppendLine("| krbtgt password age | $($ad.KrbtgtPasswordAgeDays) days |")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("FSMO: Schema=$($ad.FSMO.SchemaMaster), Naming=$($ad.FSMO.DomainNamingMaster), PDC=$($ad.FSMO.PDCEmulator), RID=$($ad.FSMO.RIDMaster), Infra=$($ad.FSMO.InfrastructureMaster)")
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('## Reference summary')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Severity | Count |')
[void]$md.AppendLine('|---|---|')
foreach ($sev in 'Blocker','High','Medium','Low','Info') {
    $n = @($Kit.References | Where-Object { $_.Severity -eq $sev }).Count
    if ($n) { [void]$md.AppendLine("| $sev | $n |") }
}
[void]$md.AppendLine('')
[void]$md.AppendLine('Full detail in REFERENCES.md. Structured data in discovery.json, sections\ and csv\.')
[void]$md.AppendLine('')

[void]$md.AppendLine('## Roles installed')
[void]$md.AppendLine('')
foreach ($r in @($D['Roles'] | Where-Object { $_.FeatureType -eq 'Role' })) {
    [void]$md.AppendLine("- $($r.DisplayName) (``$($r.Name)``)")
}
[void]$md.AppendLine('')

if ($D['Shares'] -and $D['Shares'].Shares) {
    [void]$md.AppendLine('## Shares')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Share | Path | Size GB | Files | ABE | Encrypted | Explicit-ACL folders |')
    [void]$md.AppendLine('|---|---|---|---|---|---|---|')
    foreach ($s in $D['Shares'].Shares) {
        $explicit = @($s.AclSummary | Where-Object { $_.Level -gt 0 }).Count
        [void]$md.AppendLine("| $($s.Name) | $($s.Path) | $($s.Size.GB) | $($s.Size.Files) | $($s.FolderEnumerationMode) | $($s.EncryptData) | $explicit |")
    }
    [void]$md.AppendLine('')
    [void]$md.AppendLine('Active SMB clients at collection time: ' + ((@($D['Shares'].UniqueClients)) -join ', '))
    $smb1 = @($D['Shares'].ActiveSessions | Where-Object { "$($_.Dialect)" -like '1*' })
    if ($smb1.Count -gt 0) { [void]$md.AppendLine(''); [void]$md.AppendLine("**SMB1 clients connected now: $(($smb1 | ForEach-Object { $_.ClientComputerName }) -join ', ')**") }
    [void]$md.AppendLine('')
}

if ($D['IpInventory'] -and $D['IpInventory'].FreeRanges) {
    [void]$md.AppendLine('## IP inventory (no ping sweep)')
    [void]$md.AppendLine('')
    [void]$md.AppendLine("Used addresses seen: $(@($D['IpInventory'].Used).Count). Sources: DHCP leases/reservations, DNS A records, ARP/neighbor cache.")
    [void]$md.AppendLine('Free ranges are candidates only: cross-check IT Glue and DHCP exclusions before using one.')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Subnet | Free range | Count |')
    [void]$md.AppendLine('|---|---|---|')
    foreach ($f in @($D['IpInventory'].FreeRanges | Select-Object -First 40)) { [void]$md.AppendLine("| $($f.Subnet) | $($f.Start) - $($f.End) | $($f.Count) |") }
    [void]$md.AppendLine('')
}

if ($D['KnownApplications']) {
    [void]$md.AppendLine('## Hosted applications requiring specific handling')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Application | Severity | Note |')
    [void]$md.AppendLine('|---|---|---|')
    foreach ($a in @($D['KnownApplications'])) {
        [void]$md.AppendLine("| $($a.Application) | $($a.Severity) | $(ConvertTo-MdCell $a.MigrationNote) |")
    }
    [void]$md.AppendLine('')
}

[void]$md.AppendLine('## Collection ledger')
[void]$md.AppendLine('')
[void]$md.AppendLine('| Collector | Status |')
[void]$md.AppendLine('|---|---|')
foreach ($l in $Kit.Ledger) { [void]$md.AppendLine("| $($l.Collector) | $($l.Status) |") }
[void]$md.AppendLine('')
[void]$md.AppendLine('## Next steps')
[void]$md.AppendLine('')
[void]$md.AppendLine('1. Copy the zip off this server. Upload CLAUDE-BUNDLE\ to the migration Claude project if you use one.')
[void]$md.AppendLine('2. Menu option 2 (New-MigrationArtifacts.ps1) turns this folder into the reviewed import scripts and runbook.')
[void]$md.AppendLine('3. Rerun discovery about a week before cutover to catch drift.')
Write-KitText -Path (Join-Path $outDir 'SUMMARY.md') -Text $md.ToString()

# ---- Ledger last so it includes everything above, then the combined JSON
[void](Save-KitSection -Key 'CollectionLedger' -Object $Kit.Ledger)
Write-KitLedgerMd -Path (Join-Path $outDir 'LEDGER.md') -Title $env:COMPUTERNAME
Write-Host '  discovery.json...' -ForegroundColor Gray
try { Write-KitCombinedJson -Path (Join-Path $outDir 'discovery.json') }
catch { Write-Host ("  [!] Combined JSON failed: {0}. sections\ holds every section." -f $_.Exception.Message) -ForegroundColor Yellow }

[void](New-KitClaudeBundle -Purpose 'Windows Server migration discovery (source server)')
Stop-Transcript | Out-Null

$sanitizedDir = $null
if ($Sanitize) {
    Write-Host '  sanitized copy...' -ForegroundColor Gray
    try { $sanitizedDir = New-KitSanitizedCopy -ExtraTerms $SanitizeTerms } catch { Write-Host ("  [!] Sanitize failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
}

$zip = $null
if (-not $NoZip) {
    try { $zip = "$outDir.zip"; Save-KitZip -Folder $outDir -ZipPath $zip } catch { $zip = $null; Write-Host ("  [!] Zip failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
    if ($sanitizedDir) { try { Save-KitZip -Folder $sanitizedDir -ZipPath "$sanitizedDir.zip" } catch { } }
}

$L = $Kit.Ledger
Write-Host ''
Write-Host 'Discovery complete.' -ForegroundColor Green
Write-Host ("Output    : {0}" -f $outDir)
if ($zip) { Write-Host ("Zip       : {0}" -f $zip) }
if ($sanitizedDir) { Write-Host ("Sanitized : {0}" -f $sanitizedDir) }
Write-Host ("Collectors: {0} collected, {1} skipped, {2} failed, {3} partial, {4} empty" -f
    @($L | Where-Object { $_.Status -eq 'Collected' }).Count, @($L | Where-Object { $_.Status -eq 'Skipped' }).Count,
    @($L | Where-Object { $_.Status -eq 'Failed' }).Count, @($L | Where-Object { $_.Status -eq 'Partial' }).Count,
    @($L | Where-Object { $_.Status -eq 'Empty' }).Count)
Write-Host ("References: {0} ({1} blocker, {2} high)" -f $Kit.References.Count,
    @($Kit.References | Where-Object { $_.Severity -eq 'Blocker' }).Count, @($Kit.References | Where-Object { $_.Severity -eq 'High' }).Count)
Write-Host ''
Write-Host 'Copy the zip off this server. Read LEDGER.md first. CLAUDE-BUNDLE\ is ready for a Claude project.' -ForegroundColor Cyan

# ---- Companion discovery for roles that are their own workstream
$companions = @()
foreach ($a in @($D['KnownApplications'])) {
    if ($a.ServiceName -eq 'CertSvc') { $companions += 'Invoke-CADiscovery.ps1' }
    if ($a.ServiceName -eq 'IAS')     { $companions += 'Invoke-NpsDiscovery.ps1' }
}
foreach ($c in $companions) {
    $path = Join-Path $PSScriptRoot $c
    if ($RunCompanions) {
        Write-Host ''
        Write-Host ("Running companion {0}..." -f $c) -ForegroundColor Cyan
        & $path -OutputPath $OutputPath
    } else {
        Write-Host ("This server also needs {0} (menu option 6/7, or -RunCompanions)." -f $c) -ForegroundColor Yellow
    }
}

#endregion
