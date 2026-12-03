#Requires -Version 4.0
<#
.SYNOPSIS
    Step 4 of the Migration toolkit ("Baseline"). Read-only baseline of a NEW server (physical
    host, Hyper-V host or VM): scores a "good looks like" checklist, writes an ITGlue
    Configuration export, and optionally verifies the migration against the source discovery.

.DESCRIPTION
    Run this ON the new hardware or inside each new VM, elevated. It changes nothing; it writes
    only its own output folder.

    Output: <OutputPath>\<HOST>-Baseline-<stamp>\ and a .zip of it.
        CHECKLIST.md                    Pass / Warn / Manual per area. Read this first.
        BASELINE.md                     Summary of the box.
        itglue\ITGLUE-CONFIGURATION.md  ITGlue Configuration fields, interfaces, notes, related items.
        itglue\itglue-configuration.json Same data for the Claude-in-Chrome "itglue-fill" workflow.
        VERIFY.md                       Only with -CompareTo: what moved and what did not.
        LEDGER.md, baseline.json, sections\, csv\, raw\, CLAUDE-BUNDLE\, transcript.log

    ITGlue is filled in through the browser from the export, never through the API.
    Runs on Server 2012 R2, 2016, 2019, 2022 and 2025 (PowerShell 4.0 and later).

.PARAMETER OutputPath
    Parent folder for the output. Defaults to the toolkit's Output folder.
.PARAMETER CompareTo
    Source discovery (discovery.json, its folder or zip) to verify the migration against.
.PARAMETER AgentPatterns
    Extra service-name patterns to treat as RMM / security / backup agents (your RMM's service name).
.PARAMETER ConfigurationType
    ITGlue Configuration Type. Default: 'Managed Server' for physical, 'Managed Virtual Server' for VMs.
.PARAMETER ConfigurationStatus
    ITGlue Configuration Status. Default 'Active'.
.PARAMETER Location, InstalledBy, WarrantyExpires, PurchasedBy, Contact
    Hand-entered ITGlue fields you already know. Anything left blank is listed as Manual.
.PARAMETER SyncedFields
    ITGlue fields your PSA/RMM sync owns. They are exported but flagged "do not overwrite".
.PARAMETER EventDays
    Days of System/Application errors to summarise. Default 7.
.PARAMETER NoZip
    Do not zip the output folder.

.EXAMPLE
    .\Invoke-ServerBaseline.ps1 -AgentPatterns 'MyRMM' -Location 'Main office server room'
.EXAMPLE
    .\Invoke-ServerBaseline.ps1 -CompareTo ..\Output\FS01-Discovery-20261201-101500.zip
#>

[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$CompareTo,
    [string[]]$AgentPatterns = @(),
    [string]$ConfigurationType,
    [string]$ConfigurationStatus = 'Active',
    [string]$Location,
    [string]$InstalledBy,
    [string]$WarrantyExpires,
    [string]$PurchasedBy,
    [string]$Contact,
    [string[]]$SyncedFields = @('Name','Hostname','Serial Number','Manufacturer','Model','Operating System','Primary IP','MAC Address'),
    [int]$EventDays = 7,
    [switch]$NoZip,
    # Development/testing only: run without elevation (some collectors will be thin).
    [switch]$SkipElevationCheck
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$kitRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $kitRoot 'Lib\MigrationKit.psm1') -Force -DisableNameChecking
if (-not $OutputPath) { $OutputPath = Join-Path $kitRoot 'Output' }

if (-not (Test-Elevated) -and -not $SkipElevationCheck) {
    Write-Error 'This script must run in an elevated PowerShell session. Right-click, Run as Administrator.'
    return
}

$Kit    = New-KitRun -OutputPath $OutputPath -Kind 'Baseline'
$outDir = $Kit.OutDir
$rawDir = $Kit.RawDir
$osInfo = Get-KitOsInfo
Start-Transcript -Path (Join-Path $outDir 'transcript.log') -Force | Out-Null

Write-Host ''
Write-Host ("Server Baseline - Migration toolkit v{0} - read only" -f (Get-KitVersion)) -ForegroundColor Cyan
Write-Host ("Host       : {0}" -f $env:COMPUTERNAME)
Write-Host ("OS         : {0} (build {1}, Server {2})" -f $osInfo.Caption, $osInfo.Build, $osInfo.Release)
Write-Host ("Output     : {0}" -f $outDir)
Write-Host ''

$identity = Set-KitIdentity
[void](Save-KitSection -Key 'Identity' -Object $identity)
$cs = Get-CimCompat -ClassName Win32_ComputerSystem
$isDC = ($cs.DomainRole -ge 4)
$hasFeatureCmd = [bool](Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)
$defaultPatterns = @('Huntress','ThreatLocker','SentinelOne','Sentinel Agent','CrowdStrike','CSFalcon','Sophos','Webroot','Bitdefender',
    'ESET','Malwarebytes','Cylance','Carbon Black','Datto','Kaseya','NinjaRMM','Ninja','N-able','Advanced Monitoring Agent','Windows Agent',
    'ConnectWise','ScreenConnect','Automate','LTService','Atera','Syncro','Action1','Splashtop','TeamViewer','Veeam','Axcient','Acronis',
    'Cove','Backup Manager','ShadowProtect','StorageCraft','Unitrends','Commvault','Arcserve','Windows Server Backup','wbengine','Duo')

#region ---------------------------------------------------------------- Collectors

Write-Host '[ Collecting ]' -ForegroundColor Cyan

Invoke-Collector -Name 'Hardware, firmware, licensing and agents' -Key 'Hardware' -Body {
    Get-KitHardwareFacts -AgentPatterns ($defaultPatterns + $AgentPatterns)
}
$hw = $Kit.Data['Hardware']

Invoke-Collector -Name 'Roles and features' -Key 'Roles' -Precondition { $hasFeatureCmd } -SkipReason 'Get-WindowsFeature not available (client OS)' -Body {
    @(Get-WindowsFeature | Where-Object Installed | Select-Object Name, DisplayName, FeatureType)
}

Invoke-Collector -Name 'Core licensing (Windows Server Standard/Datacenter)' -Key 'Licensing' -Body {
    $cpus = @(Get-CimCompat -ClassName Win32_Processor)
    $perSocket = @($cpus | ForEach-Object { [math]::Max(8, [int]$_.NumberOfCores) })
    $required = [math]::Max(16, ($perSocket | Measure-Object -Sum).Sum)
    [PSCustomObject]@{
        Edition              = $hw.EditionID
        Sockets              = $cpus.Count
        PhysicalCores        = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
        CoreLicensesRequired = $required
        Rule                 = 'Every physical core licensed, minimum 8 per processor and 16 per server. Standard: 2 OSEs (VMs) per full licensing, stack again for 2 more. Datacenter: unlimited.'
        VMsPerStackStandard  = 2
    }
}

Invoke-Collector -Name 'Hyper-V host, VMs, disks, switches and checkpoints' -Key 'HyperV' `
    -Precondition { [bool](Get-Command Get-VM -ErrorAction SilentlyContinue) -and [bool](Get-Service vmms -ErrorAction SilentlyContinue) } `
    -SkipReason 'Hyper-V role not installed' -Body {
    $vms = @(Get-VM -ErrorAction SilentlyContinue)
    [PSCustomObject]@{
        Host = (Get-VMHost | Select-Object LogicalProcessorCount, @{n='MemGB';e={[math]::Round($_.MemoryCapacity / 1GB)}},
                    VirtualHardDiskPath, VirtualMachinePath, NumaSpanningEnabled, EnableEnhancedSessionMode)
        VMs  = @($vms | Select-Object Name, @{n='State';e={[string]$_.State}}, Generation, Version, ProcessorCount,
                    @{n='StartupGB';e={[math]::Round($_.MemoryStartup / 1GB, 1)}}, DynamicMemoryEnabled,
                    @{n='AutomaticStartAction';e={[string]$_.AutomaticStartAction}}, AutomaticStartDelay,
                    @{n='AutomaticStopAction';e={[string]$_.AutomaticStopAction}}, @{n='CheckpointType';e={[string]$_.CheckpointType}}, Path)
        Disks = @($vms | Get-VMHardDiskDrive -ErrorAction SilentlyContinue | ForEach-Object {
                    $v = Get-VHD -Path $_.Path -ErrorAction SilentlyContinue
                    [PSCustomObject]@{ VM = $_.VMName; Path = $_.Path; Type = [string]$v.VhdType
                        MaxGB = [math]::Round($v.Size / 1GB); FileGB = [math]::Round($v.FileSize / 1GB) } })
        Switches = @(Get-VMSwitch -ErrorAction SilentlyContinue | Select-Object Name, @{n='SwitchType';e={[string]$_.SwitchType}}, AllowManagementOS,
                    @{n='EmbeddedTeaming';e={ if ($_.PSObject.Properties['EmbeddedTeamingEnabled']) { $_.EmbeddedTeamingEnabled } else { $null } }},
                    @{n='NICs';e={ @($_.NetAdapterInterfaceDescriptions) -join '; ' }})
        VMNics = @($vms | Get-VMNetworkAdapter -ErrorAction SilentlyContinue | ForEach-Object {
                    $vl = $null; try { $vl = (Get-VMNetworkAdapterVlan -VMNetworkAdapter $_ -ErrorAction Stop).AccessVlanId } catch { }
                    [PSCustomObject]@{ VM = $_.VMName; Name = $_.Name; Switch = $_.SwitchName; MacAddress = $_.MacAddress; IPs = (@($_.IPAddresses) -join ' '); VLAN = $vl } })
        Checkpoints = @($vms | Get-VMSnapshot -ErrorAction SilentlyContinue | Select-Object VMName, Name, @{n='Type';e={[string]$_.SnapshotType}}, CreationTime)
        Integration = @($vms | Get-VMIntegrationService -ErrorAction SilentlyContinue | Select-Object VMName, Name, Enabled, PrimaryStatusDescription)
    }
}

Invoke-Collector -Name 'Guest of a hypervisor (host name)' -Key 'GuestInfo' -Precondition { $hw.IsVirtual } -SkipReason 'Physical server' -Body {
    $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -ErrorAction SilentlyContinue
    [PSCustomObject]@{ Platform = $hw.Platform; HyperVHost = $p.PhysicalHostNameFullyQualified; VirtualMachineName = $p.VirtualMachineName }
}

Invoke-Collector -Name 'Volumes and disks' -Key 'Storage' -Body {
    $vols = $null
    if (Get-Command Get-Volume -ErrorAction SilentlyContinue) {
        $vols = @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | ForEach-Object {
            $pct = $null; if ($_.Size) { $pct = [math]::Round(100 * $_.SizeRemaining / $_.Size) }
            [PSCustomObject]@{ DriveLetter = $_.DriveLetter; Label = $_.FileSystemLabel; FileSystem = $_.FileSystem; Health = [string]$_.HealthStatus
                SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.SizeRemaining / 1GB, 1); FreePct = $pct
                AllocationUnit = Get-AllocationUnitSize -DriveLetter $_.DriveLetter } })
    } else {
        $vols = @(Get-CimCompat -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
            $pct = $null; if ($_.Size) { $pct = [math]::Round(100 * $_.FreeSpace / $_.Size) }
            [PSCustomObject]@{ DriveLetter = $_.DeviceID.TrimEnd(':'); Label = $_.VolumeName; FileSystem = $_.FileSystem; Health = 'n/a'
                SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.FreeSpace / 1GB, 1); FreePct = $pct; AllocationUnit = $null } })
    }
    $disks = $null
    if (Get-Command Get-Disk -ErrorAction SilentlyContinue) {
        $disks = @(Get-Disk -ErrorAction SilentlyContinue | Select-Object Number, FriendlyName, @{n='PartitionStyle';e={[string]$_.PartitionStyle}},
            @{n='Health';e={[string]$_.HealthStatus}}, @{n='Operational';e={ @($_.OperationalStatus) -join ',' }}, @{n='SizeGB';e={[math]::Round($_.Size / 1GB)}})
    }
    [PSCustomObject]@{ Volumes = $vols; Disks = $disks; PhysicalDisks = $hw.PhysicalDisks }
}

Invoke-Collector -Name 'Services (all, and automatic-but-stopped)' -Key 'Services' -Body {
    $svc = @(Get-CimCompat -ClassName Win32_Service)
    # Services that are Automatic but legitimately stopped (trigger-start / delayed / one-shot)
    $benign = 'gupdate|MapsBroker|RemoteRegistry|sppsvc|edgeupdate|WbioSrvc|tiledatamodelsvc|ShellHWDetection|CDPSvc|TrustedInstaller|BITS|wuauserv|UsoSvc|DoSvc|WaaSMedicSvc|clr_optimization|GoogleUpdater|MSMQ|Net\.Tcp|sacsvr|stisvc|WinDefend'
    [PSCustomObject]@{
        All         = @($svc | Select-Object Name, DisplayName, StartMode, State, StartName, PathName)
        AutoStopped = @($svc | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.Name -notmatch $benign } | Select-Object Name, DisplayName, StartName)
    }
}

Invoke-Collector -Name 'Network, firewall, RDP and time' -Key 'Network' -Body {
    $fw = $null
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        $fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled, @{n='DefaultInbound';e={[string]$_.DefaultInboundAction}}, @{n='DefaultOutbound';e={[string]$_.DefaultOutboundAction}})
    }
    $ts  = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    $nla = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    $src = (& w32tm.exe /query /source 2>$null) -join ' '
    [PSCustomObject]@{
        Adapters    = $hw.NetworkAdapters
        Firewall    = $fw
        RdpEnabled  = ($ts.fDenyTSConnections -eq 0)
        RdpNla      = ($nla.UserAuthentication -eq 1)
        RdpPort     = $nla.PortNumber
        TimeSource  = $src.Trim()
        TimeStatus  = (& w32tm.exe /query /status 2>$null)
        TimeZone    = $hw.TimeZone
        IPv6Bound   = $(if (Get-Command Get-NetAdapterBinding -ErrorAction SilentlyContinue) { [bool](Get-NetAdapterBinding -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Where-Object Enabled) } else { $null })
    }
}

Invoke-Collector -Name 'Local administrators and users' -Key 'LocalAccounts' -Precondition { -not $isDC } -SkipReason 'Domain controller (no local SAM)' -Body {
    Get-LocalAccountsCompat
}

Invoke-Collector -Name 'Scheduled tasks outside \Microsoft\' -Key 'ScheduledTasks' -Precondition { [bool](Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) } -Body {
    @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
        $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        [PSCustomObject]@{ Task = $_.TaskPath + $_.TaskName; State = [string]$_.State; RunAs = $_.Principal.UserId
            LastRun = $i.LastRunTime; LastResult = $i.LastTaskResult; NextRun = $i.NextRunTime
            Actions = (@($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ') } })
}

Invoke-Collector -Name 'Event log health' -Key 'EventHealth' -Body {
    $since = (Get-Date).AddDays(-$EventDays)
    $errs = @(Get-WinEvent -FilterHashtable @{ LogName = 'System','Application'; Level = 1,2; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue)
    $shut = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41,1074,6008; StartTime = (Get-Date).AddDays(-30) } -ErrorAction SilentlyContinue)
    $hv = @()
    foreach ($ln in 'Microsoft-Windows-Hyper-V-VMMS-Admin','Microsoft-Windows-Hyper-V-Worker-Admin') {
        $hv += @(Get-WinEvent -FilterHashtable @{ LogName = $ln; Level = 1,2,3; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue)
    }
    [PSCustomObject]@{
        Days      = $EventDays
        TopErrors = @($errs | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 25 Count, Name,
                      @{n='Latest';e={$_.Group[0].TimeCreated}}, @{n='Sample';e={ (([string]$_.Group[0].Message) -split "`n")[0] }})
        Shutdowns30d = @($shut | Select-Object TimeCreated, Id, ProviderName, @{n='Message';e={ (([string]$_.Message) -split "`n")[0] }})
        UnexpectedShutdowns30d = @($shut | Where-Object { $_.Id -in 41, 6008 }).Count
        HyperVWarnings = @($hv | Select-Object -First 100 TimeCreated, LogName, Id, LevelDisplayName, @{n='Message';e={ (([string]$_.Message) -split "`n")[0] }})
        LogSizes  = @(Get-WinEvent -ListLog System, Application, Security -ErrorAction SilentlyContinue | Select-Object LogName, RecordCount, @{n='Mode';e={[string]$_.LogMode}}, @{n='MaxMB';e={[math]::Round($_.MaximumSizeInBytes / 1MB)}})
    }
}

Invoke-Collector -Name 'Installed software' -Key 'Software' -Body { Get-InstalledSoftware }

Invoke-Collector -Name 'Backup and VSS' -Key 'Backup' -Body {
    $wb = $null
    if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) {
        try { $wb = Get-WBSummary -ErrorAction Stop | Select-Object LastSuccessfulBackupTime, LastBackupResultHR, NumberOfVersions, NextBackupTime } catch { }
    }
    $rx = 'Veeam|Datto|Axcient|Acronis|Cove|Backup Manager|ShadowProtect|StorageCraft|Unitrends|Commvault|Arcserve|wbengine|Backup'
    [PSCustomObject]@{
        BackupAgents = @($hw.Agents | Where-Object { $_.DisplayName -match $rx -or $_.Name -match $rx })
        WindowsServerBackup = $wb
        VssWriters = $hw.VssWriters
        VssWritersNotStable = @($hw.VssWriters | Where-Object { $_.State -notmatch 'Stable' -or ($_.LastError -and $_.LastError -ne 'No error') })
    }
}

Invoke-Collector -Name 'Shares and share permissions' -Key 'Shares' -Precondition { [bool](Get-Command Get-SmbShare -ErrorAction SilentlyContinue) } -Body {
    $sh = @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -notmatch '^[A-Za-z]\$$|^(ADMIN|IPC)\$$' })
    @($sh | ForEach-Object {
        $root = $null; try { $root = @((Get-Acl -LiteralPath $_.Path -ErrorAction Stop).Access | ForEach-Object { '{0}:{1}:{2}' -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights }) } catch { }
        [PSCustomObject]@{ Name = $_.Name; Path = $_.Path; Description = $_.Description; FolderEnumerationMode = [string]$_.FolderEnumerationMode
            SharePermissions = @(Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue | ForEach-Object { '{0}:{1}:{2}' -f $_.AccountName, $_.AccessControlType, $_.AccessRight })
            RootNtfs = $root } })
}

Invoke-Collector -Name 'Printers' -Key 'Print' -Precondition { [bool](Get-Command Get-Printer -ErrorAction SilentlyContinue) -and (Get-Service Spooler -ErrorAction SilentlyContinue).Status -eq 'Running' } -Body {
    @(Get-Printer -ErrorAction SilentlyContinue | Select-Object Name, ShareName, Shared, DriverName, PortName)
}

Invoke-Collector -Name 'DHCP scopes' -Key 'Dhcp' -Precondition { [bool](Get-Service DHCPServer -ErrorAction SilentlyContinue) -and (Test-ModulePresent 'DhcpServer') } -SkipReason 'DHCP Server role not present' -Body {
    Import-Module DhcpServer
    [PSCustomObject]@{
        Scopes = @(Get-DhcpServerv4Scope | Select-Object @{n='ScopeId';e={$_.ScopeId.IPAddressToString}}, Name, @{n='State';e={[string]$_.State}})
        Authorized = @(Get-DhcpServerInDC -ErrorAction SilentlyContinue | Select-Object @{n='IPAddress';e={[string]$_.IPAddress}}, DnsName)
    }
}

Invoke-Collector -Name 'Domain controller health' -Key 'DcHealth' -Precondition { $isDC } -SkipReason 'Not a domain controller' -Body {
    $dc = & dcdiag.exe /q 2>&1; $rp = & repadmin.exe /replsummary 2>&1; $fs = & netdom.exe query fsmo 2>&1
    $dc | Out-File (Join-Path $rawDir 'dcdiag.txt') -Encoding UTF8
    $rp | Out-File (Join-Path $rawDir 'repadmin-replsummary.txt') -Encoding UTF8
    $users = $null
    if (Test-ModulePresent 'ActiveDirectory') { Import-Module ActiveDirectory; $users = @(Get-ADUser -Filter 'Enabled -eq $true').Count }
    [PSCustomObject]@{ DcDiagFailures = @($dc | Where-Object { $_ -match 'failed test' }); ReplSummary = ($rp -join "`n"); Fsmo = ($fs -join "`n"); EnabledUsers = $users }
}

#endregion

#region ---------------------------------------------------------------- Checklist scoring

$D = $Kit.Data
$check = New-Object System.Collections.ArrayList
function Add-Check {
    param([string]$Area, [string]$What, [string]$Result, [string]$Detail, [string]$Good)
    [void]$check.Add((New-Object PSObject -Property ([ordered]@{ Area = $Area; Check = $What; Result = $Result; Detail = $Detail; GoodLooksLike = $Good })))
}

$lastFix = @($hw.LastHotfixes | Where-Object { $_.InstalledOn } | Select-Object -First 1)
$fixAge = $null; if ($lastFix.Count) { try { $fixAge = [int]((Get-Date) - [datetime]$lastFix[0].InstalledOn).TotalDays } catch { } }
Add-Check 'OS and patches' 'Latest update installed' $(if ($null -ne $fixAge -and $fixAge -le 45) { 'Pass' } else { 'Warn' }) ("Build $($hw.OSBuild); last hotfix $(if ($lastFix.Count) { "$($lastFix[0].HotFixID), $fixAge days ago" } else { 'unknown' })") 'Latest cumulative update'
Add-Check 'OS and patches' 'No reboot pending' $(if ($hw.PendingReboot.Pending) { 'Warn' } else { 'Pass' }) $hw.PendingReboot.Reasons 'No reboot pending'
Add-Check 'Activation' 'Windows licensed' $(if ($hw.LicenseStatus -eq 'Licensed') { 'Pass' } else { 'Warn' }) ("$($hw.LicenseStatus) via $($hw.LicenseChannel)") 'Licensed'
if (-not $hw.IsVirtual) {
    Add-Check 'Core licensing' 'Physical cores vs licensed cores' 'Manual' ("$($D['Licensing'].PhysicalCores) cores in $($D['Licensing'].Sockets) socket(s); $($D['Licensing'].CoreLicensesRequired) core licenses needed per stack") 'Licensed cores cover every physical core, enough stacks for the VM count'
    Add-Check 'Firmware' 'BMC, UEFI, RAID and drive firmware current' 'Manual' "BIOS $($hw.BIOSVersion) ($($hw.BIOSDate)). Check the rest in the BMC." 'Current, no open alerts in the BMC log'
    Add-Check 'Storage' 'RAID virtual drive optimal, no predictive failures' 'Manual' 'Windows sees only the virtual drive; check the BMC / RAID utility.' 'Optimal, nothing degraded or rebuilding'
    Add-Check 'Power' 'Both PSUs present, redundant, on separate protected circuits' 'Manual' '' 'Redundant, not sharing one chained strip'
    Add-Check 'Warranty' 'Support registered against the serial' 'Manual' "Serial $($hw.SerialNumber)" 'Active for the contracted term'
    Add-Check 'BMC access' 'Management IP set, default account not in use' $(if ($hw.BMC) { 'Manual' } else { 'Manual' }) $(if ($hw.BMC) { "BMC $($hw.BMC.IPAddress) ($($hw.BMC.AddressSource)), MAC $($hw.BMC.MACAddress)" } else { 'BMC not visible from Windows (no IPMI driver or not supported)' }) 'On a management address, default account disabled'
}
if ($D['Roles']) {
    $roleNames = @($D['Roles'] | Where-Object { $_.FeatureType -eq 'Role' } | ForEach-Object { $_.Name })
    if ($D['HyperV']) {
        $extra = @($roleNames | Where-Object { $_ -notin 'Hyper-V','FileAndStorage-Services' })
        Add-Check 'Roles' 'Hyper-V host runs Hyper-V only' $(if ($extra.Count) { 'Warn' } else { 'Pass' }) ("Roles: " + ($roleNames -join ', ')) 'Hyper-V and management tools only (keeps both Standard VM rights)'
    } else {
        Add-Check 'Roles' 'Installed roles match the build plan' 'Manual' ($roleNames -join ', ') 'Only what the plan calls for'
    }
}
if ($D['HyperV']) {
    $hv = $D['HyperV']
    $onC = @(@($hv.Host.VirtualHardDiskPath, $hv.Host.VirtualMachinePath) | Where-Object { $_ -match '^C:' })
    Add-Check 'Hyper-V host' 'Default VM and VHD paths on the data volume' $(if ($onC.Count) { 'Warn' } else { 'Pass' }) ("VHD: $($hv.Host.VirtualHardDiskPath); VM: $($hv.Host.VirtualMachinePath)") 'Paths on the data volume, not C:'
    $gen1 = @($hv.VMs | Where-Object { $_.Generation -eq 1 })
    $noStart = @($hv.VMs | Where-Object { $_.AutomaticStartAction -eq 'Nothing' })
    Add-Check 'VMs' 'Generation 2, automatic start configured' $(if ($gen1.Count -or $noStart.Count) { 'Warn' } else { 'Pass' }) ("$(@($hv.VMs).Count) VM(s); Gen1: $(($gen1 | ForEach-Object { $_.Name }) -join ', '); no auto start: $(($noStart | ForEach-Object { $_.Name }) -join ', ')") 'Gen 2, current config version, auto start with a delay for anything that needs the DC first'
    $onCdisk = @($hv.Disks | Where-Object { $_.Path -match '^C:' })
    Add-Check 'Virtual disks' 'No VHDX on C:' $(if ($onCdisk.Count) { 'Warn' } else { 'Pass' }) ("$(@($hv.Disks).Count) disk(s); types: $((@($hv.Disks | ForEach-Object { $_.Type }) | Select-Object -Unique) -join ', ')") 'Type chosen on purpose, nothing on C:'
    Add-Check 'Virtual network' 'No checkpoints left from staging' $(if (@($hv.Checkpoints).Count) { 'Warn' } else { 'Pass' }) ("Checkpoints: $(@($hv.Checkpoints).Count); switches: $((@($hv.Switches | ForEach-Object { "$($_.Name) ($($_.SwitchType))" })) -join ', ')") 'External switch on a SET team, no checkpoints'
}
$as = @($D['Services'].AutoStopped)
Add-Check 'Services' 'Automatic services running' $(if ($as.Count) { 'Warn' } else { 'Pass' }) (($as | ForEach-Object { $_.Name }) -join ', ') 'Only delayed or trigger-start services stopped'
$lowVol = @($D['Storage'].Volumes | Where-Object { $_.FreePct -ne $null -and $_.FreePct -lt 15 })
$badVol = @($D['Storage'].Volumes | Where-Object { $_.Health -and $_.Health -notin 'Healthy','n/a' })
Add-Check 'Disks' 'Volumes healthy with free space' $(if ($lowVol.Count -or $badVol.Count) { 'Warn' } else { 'Pass' }) ((@($D['Storage'].Volumes) | ForEach-Object { "$($_.DriveLetter): $($_.FreeGB)/$($_.SizeGB) GB free ($($_.FreePct)%)" }) -join '; ') 'Healthy, room for the migrated data plus growth'
$bk = $D['Backup']
Add-Check 'Backup' 'Backup agent present, VSS writers stable' $(if (@($bk.BackupAgents).Count -and -not @($bk.VssWritersNotStable).Count) { 'Pass' } else { 'Warn' }) ("Agents: $((@($bk.BackupAgents) | ForEach-Object { $_.DisplayName }) -join ', '); writers not stable: $(@($bk.VssWritersNotStable).Count)") 'Last job good within a day, every writer Stable with no error'
$sec = @($hw.Agents | Where-Object { $_.DisplayName -notmatch 'Veeam|Datto|Axcient|Acronis|Cove|Backup|ShadowProtect|StorageCraft|Unitrends|Commvault|Arcserve|wbengine' })
$secStopped = @($sec | Where-Object { $_.State -ne 'Running' })
Add-Check 'Security agents' 'EDR / RMM / remote access agents present and running' $(if ($sec.Count -and -not $secStopped.Count) { 'Pass' } else { 'Warn' }) ((@($sec) | ForEach-Object { "$($_.DisplayName) [$($_.State)]" }) -join ', ') 'All standard agents present and running'
$prim = @($hw.NetworkAdapters | Where-Object { $_.Gateway } | Select-Object -First 1)
$publicDns = @($hw.NetworkAdapters | Where-Object { $_.DnsServers -match '\b(8\.8\.|1\.1\.1\.|9\.9\.9\.|208\.67\.)' })
Add-Check 'Network' 'Static IP, DNS on internal DCs' $(if ($prim.Count -and $prim[0].Dhcp -ne 'Enabled' -and -not ($cs.PartOfDomain -and $publicDns.Count)) { 'Pass' } else { 'Warn' }) $(if ($prim.Count) { "$($prim[0].Name): $($prim[0].IPv4) gw $($prim[0].Gateway) dns $($prim[0].DnsServers) dhcp $($prim[0].Dhcp)" } else { 'No adapter with a default gateway' }) 'Static, DNS pointed only at internal DCs, links at expected speed'
$fwOff = @($D['Network'].Firewall | Where-Object { -not $_.Enabled -or "$($_.Enabled)" -eq 'False' })
Add-Check 'Firewall and RDP' 'Firewall on for every profile; RDP with NLA' $(if ($fwOff.Count -or ($D['Network'].RdpEnabled -and -not $D['Network'].RdpNla)) { 'Warn' } else { 'Pass' }) ("Firewall off: $((@($fwOff) | ForEach-Object { $_.Name }) -join ', '); RDP $($D['Network'].RdpEnabled), NLA $($D['Network'].RdpNla)") 'Firewall on for every profile, RDP the way you intend'
$tsrc = "$($D['Network'].TimeSource)"
Add-Check 'Time' 'Time source correct' $(if ($tsrc -match 'Local CMOS|Free-running|VM IC Time' -and $cs.PartOfDomain) { 'Warn' } else { 'Pass' }) $tsrc 'Domain hierarchy on members, PDC emulator on external NTP'
if ($D['LocalAccounts']) {
    Add-Check 'Local admins' 'Administrators membership expected' 'Manual' ((@($D['LocalAccounts'].Administrators) | ForEach-Object { $_.Name }) -join ', ') 'Expected groups plus one break-glass account'
}
$badTasks = @($D['ScheduledTasks'] | Where-Object { $_.LastResult -and "$($_.LastResult)" -notin '0','267009','267011','267008' })
Add-Check 'Scheduled tasks' 'Non-Microsoft tasks known, last result 0' $(if ($badTasks.Count) { 'Warn' } else { 'Pass' }) ("$(@($D['ScheduledTasks']).Count) task(s); failing: $((@($badTasks) | ForEach-Object { $_.Task }) -join ', ')") 'Every task known, last result 0'
Add-Check 'Event logs' 'No unexpected shutdowns in 30 days' $(if ($D['EventHealth'].UnexpectedShutdowns30d) { 'Warn' } else { 'Pass' }) ("Unexpected (41/6008): $($D['EventHealth'].UnexpectedShutdowns30d); top error: $(@($D['EventHealth'].TopErrors)[0].Name)") 'Only planned shutdowns, no 41 or 6008 after install'
Add-Check 'Software' 'Only expected software installed' 'Manual' "$(@($D['Software']).Count) packages (csv\software.csv)" 'Only what you put there'
if ($D['DcHealth']) {
    Add-Check 'DC health' 'dcdiag and replication clean' $(if (@($D['DcHealth'].DcDiagFailures).Count) { 'Warn' } else { 'Pass' }) ((@($D['DcHealth'].DcDiagFailures)) -join '; ') 'dcdiag and replication clean, FSMO roles where you expect them'
}
if ($hw.IsVirtual) {
    Add-Check 'Guest activation' 'VM activated on its own key (or AVMA on Datacenter hosts)' $(if ($hw.LicenseStatus -eq 'Licensed') { 'Pass' } else { 'Warn' }) ("$($hw.LicenseStatus) via $($hw.LicenseChannel)") 'Activated'
}

#endregion

#region ---------------------------------------------------------------- ITGlue export

$itDir = Join-Path $outDir 'itglue'
New-Item -ItemType Directory -Path $itDir -Force | Out-Null
$prim1 = $null; if ($prim.Count) { $prim1 = $prim[0] }
$primaryIP = $null; if ($prim1) { $primaryIP = (($prim1.IPv4 -split ',\s*')[0] -replace '/\d+$','') }
if (-not $ConfigurationType) { if ($hw.IsVirtual) { $ConfigurationType = 'Managed Virtual Server' } else { $ConfigurationType = 'Managed Server' } }

$manual = New-Object System.Collections.ArrayList
function New-Field {
    param([string]$Field, $Value, [string]$Source, [string]$Note)
    $v = $Value; if ($null -ne $v) { $v = [string]$v }
    if ([string]::IsNullOrWhiteSpace($v)) { [void]$manual.Add($Field); $v = $null }
    New-Object PSObject -Property ([ordered]@{ Value = $v; Source = $Source; Synced = ($SyncedFields -contains $Field); Note = $Note })
}
$osNotes = "Build $($hw.OSBuild)"
if ($hw.DisplayVersion) { $osNotes += " ($($hw.DisplayVersion))" }
$osNotes += "; $($hw.EditionID); $($hw.LicenseStatus) via $($hw.LicenseChannel); key ...$($hw.PartialProductKey)"
$fields = [ordered]@{
    'Name'                    = New-Field 'Name' $env:COMPUTERNAME 'COMPUTERNAME'
    'Configuration Type'      = New-Field 'Configuration Type' $ConfigurationType 'parameter/default'
    'Configuration Status'    = New-Field 'Configuration Status' $ConfigurationStatus 'parameter/default'
    'Hostname'                = New-Field 'Hostname' $identity.FQDN 'FQDN'
    'Primary IP'              = New-Field 'Primary IP' $primaryIP "adapter $($prim1.Name)"
    'Default Gateway'         = New-Field 'Default Gateway' $prim1.Gateway "adapter $($prim1.Name)"
    'MAC Address'             = New-Field 'MAC Address' $prim1.MacAddress "adapter $($prim1.Name)"
    'Serial Number'           = New-Field 'Serial Number' $(if ($hw.IsVirtual) { $null } else { $hw.SerialNumber }) 'Win32_BIOS' $(if ($hw.IsVirtual) { 'VM: no hardware serial' } else { $null })
    'Asset Tag'               = New-Field 'Asset Tag' $(if ($hw.AssetTag -and $hw.AssetTag -notmatch '^(No Asset|Default|None|To Be Filled|\s*)') { $hw.AssetTag } else { $null }) 'Win32_SystemEnclosure'
    'Manufacturer'            = New-Field 'Manufacturer' $hw.Manufacturer 'Win32_ComputerSystem'
    'Model'                   = New-Field 'Model' $hw.Model 'Win32_ComputerSystem'
    'Operating System'        = New-Field 'Operating System' $hw.OS 'Win32_OperatingSystem'
    'Operating System Notes'  = New-Field 'Operating System Notes' $osNotes 'registry / licensing'
    'Location'                = New-Field 'Location' $Location 'parameter'
    'Contact'                 = New-Field 'Contact' $Contact 'parameter'
    'Installed By'            = New-Field 'Installed By' $InstalledBy 'parameter'
    'Installed At'            = New-Field 'Installed At' $(try { ([datetime]$hw.InstallDate).ToString('yyyy-MM-dd') } catch { $null }) 'OS install date'
    'Purchased By'            = New-Field 'Purchased By' $PurchasedBy 'parameter'
    'Warranty Expires'        = New-Field 'Warranty Expires' $WarrantyExpires 'parameter' 'Look up against the serial on the vendor warranty site'
}
$interfaces = @($hw.NetworkAdapters | Where-Object { $_.MacAddress } | ForEach-Object {
    New-Object PSObject -Property ([ordered]@{ Name = $_.Name; IPAddress = (($_.IPv4 -split ',\s*')[0] -replace '/\d+$',''); MACAddress = $_.MacAddress
        Primary = ($prim1 -and $_.Name -eq $prim1.Name); Notes = "$($_.Description); $($_.LinkSpeed); VLAN $($_.VlanID); DNS $($_.DnsServers)" }) })
if ($hw.BMC) {
    $interfaces += New-Object PSObject -Property ([ordered]@{ Name = 'BMC / out-of-band'; IPAddress = $hw.BMC.IPAddress; MACAddress = $hw.BMC.MACAddress; Primary = $false
        Notes = "Channel $($hw.BMC.Channel), $($hw.BMC.AddressSource), mask $($hw.BMC.SubnetMask), gw $($hw.BMC.Gateway)" })
} elseif (-not $hw.IsVirtual) { [void]$manual.Add('BMC / out-of-band IP and MAC (XCC / iDRAC / iLO)') }

$related = New-Object System.Collections.ArrayList
if ($D['HyperV']) { foreach ($v in @($D['HyperV'].VMs)) { [void]$related.Add((New-Object PSObject -Property ([ordered]@{ Kind = 'Configuration'; Name = $v.Name; Relationship = 'Hosted VM' }))) } }
if ($D['GuestInfo'] -and $D['GuestInfo'].HyperVHost) { [void]$related.Add((New-Object PSObject -Property ([ordered]@{ Kind = 'Configuration'; Name = $D['GuestInfo'].HyperVHost; Relationship = 'Hypervisor host' }))) }
if ($prim1 -and $prim1.Gateway) { [void]$related.Add((New-Object PSObject -Property ([ordered]@{ Kind = 'Configuration'; Name = "Gateway $($prim1.Gateway)"; Relationship = 'Firewall / router' }))) }
if ($prim1 -and $prim1.DnsServers) { foreach ($dns in ($prim1.DnsServers -split ',\s*')) { [void]$related.Add((New-Object PSObject -Property ([ordered]@{ Kind = 'Configuration'; Name = "DNS $dns"; Relationship = 'Domain controller / DNS' }))) } }
[void]$related.Add((New-Object PSObject -Property ([ordered]@{ Kind = 'Configuration'; Name = '<switch port / UPS>'; Relationship = 'Network switch, UPS (manual)' })))

$passwords = New-Object System.Collections.ArrayList
[void]$passwords.Add((New-Object PSObject -Property ([ordered]@{ Name = "$env:COMPUTERNAME - local Administrator / break-glass"; Note = 'Create as a separate Password linked to this configuration. Never pasted into Notes.' })))
if (-not $hw.IsVirtual) { [void]$passwords.Add((New-Object PSObject -Property ([ordered]@{ Name = "$env:COMPUTERNAME - BMC admin"; Note = 'Out-of-band controller account (default account disabled).' }))) }
if ($isDC) { [void]$passwords.Add((New-Object PSObject -Property ([ordered]@{ Name = "$env:COMPUTERNAME - DSRM"; Note = 'Directory Services Restore Mode password.' }))) }

$pass = @($check | Where-Object { $_.Result -eq 'Pass' }).Count
$warn = @($check | Where-Object { $_.Result -eq 'Warn' }).Count
$man  = @($check | Where-Object { $_.Result -eq 'Manual' }).Count
$roleLine = ''
if ($D['Roles']) { $roleLine = (@($D['Roles'] | Where-Object { $_.FeatureType -eq 'Role' } | ForEach-Object { $_.DisplayName }) -join ', ') }
$notes = New-Object System.Text.StringBuilder
[void]$notes.AppendLine("Role: $roleLine")
[void]$notes.AppendLine("Platform: $($hw.Platform) - $($hw.Manufacturer) $($hw.Model)$(if (-not $hw.IsVirtual) { ", serial $($hw.SerialNumber)" })")
[void]$notes.AppendLine("CPU: $($hw.Sockets) x $($hw.CPUModel) ($($hw.PhysicalCores) cores / $($hw.LogicalProcessors) logical); RAM $($hw.MemoryGB) GB")
[void]$notes.AppendLine("Storage: " + ((@($D['Storage'].Volumes) | ForEach-Object { "$($_.DriveLetter): $($_.SizeGB) GB" }) -join ', '))
if (-not $hw.IsVirtual) { [void]$notes.AppendLine("Physical disks: " + ((@($hw.PhysicalDisks) | ForEach-Object { "$($_.FriendlyName) $($_.SizeGB) GB $($_.MediaType)" }) -join '; ')) }
if ($D['Licensing'] -and -not $hw.IsVirtual) { [void]$notes.AppendLine("Licensing: $($hw.EditionID); $($D['Licensing'].CoreLicensesRequired) core licenses per stack (2 VMs per stack on Standard)") }
[void]$notes.AppendLine("OS installed: $(try { ([datetime]$hw.InstallDate).ToString('yyyy-MM-dd') } catch { '' }); BIOS $($hw.BIOSVersion)")
if ($hw.BMC) { [void]$notes.AppendLine("BMC: $($hw.BMC.IPAddress) ($($hw.BMC.MACAddress))") }
if ($D['HyperV']) {
    [void]$notes.AppendLine('VMs:')
    foreach ($v in @($D['HyperV'].VMs)) { [void]$notes.AppendLine("- $($v.Name): Gen $($v.Generation), $($v.ProcessorCount) vCPU, $($v.StartupGB) GB, start $($v.AutomaticStartAction)") }
}
[void]$notes.AppendLine("Agents: " + ((@($hw.Agents) | ForEach-Object { $_.DisplayName } | Select-Object -Unique) -join ', '))
[void]$notes.AppendLine("Baseline $(Get-Date -Format 'yyyy-MM-dd'): $pass pass, $warn warn, $man manual (Migration toolkit v$(Get-KitVersion)).")

$itg = New-Object PSObject -Property ([ordered]@{
    KitVersion    = Get-KitVersion
    Generated     = (Get-Date).ToString('o')
    Instructions  = 'Enter through the ITGlue web UI (Claude in Chrome skill itglue-fill), never the API. Do not overwrite fields with Synced=true; report mismatches. Passwords are placeholders only.'
    Configuration = $fields
    Interfaces    = $interfaces
    Notes         = $notes.ToString()
    RelatedItems  = @($related)
    Passwords     = @($passwords)
    ManualFields  = @($manual | Select-Object -Unique)
    Checklist     = New-Object PSObject -Property ([ordered]@{ Pass = $pass; Warn = $warn; Manual = $man })
})
Write-KitText -Path (Join-Path $itDir 'itglue-configuration.json') -Text (ConvertTo-KitJson -Tree (ConvertTo-SafeTree -Obj $itg))

$im = New-Object System.Text.StringBuilder
[void]$im.AppendLine("# ITGlue Configuration - $env:COMPUTERNAME")
[void]$im.AppendLine('')
[void]$im.AppendLine('Enter through the ITGlue web UI. Fields marked **synced** are owned by the PSA/RMM sync: do not overwrite, only report mismatches.')
[void]$im.AppendLine('')
[void]$im.AppendLine('| Field | Value | Source | Synced |')
[void]$im.AppendLine('|---|---|---|---|')
foreach ($k in $fields.Keys) {
    $f = $fields[$k]
    $val = $f.Value; if (-not $val) { $val = '_manual_' }
    [void]$im.AppendLine(('| {0} | {1} | {2} | {3} |' -f $k, (ConvertTo-MdCell $val), (ConvertTo-MdCell $f.Source), $(if ($f.Synced) { 'synced' } else { '' })))
}
[void]$im.AppendLine('')
[void]$im.AppendLine('## Interfaces')
[void]$im.AppendLine('')
[void]$im.AppendLine('| Name | IP | MAC | Primary | Notes |')
[void]$im.AppendLine('|---|---|---|---|---|')
foreach ($i in $interfaces) { [void]$im.AppendLine(('| {0} | {1} | {2} | {3} | {4} |' -f $i.Name, $i.IPAddress, $i.MACAddress, $i.Primary, (ConvertTo-MdCell $i.Notes))) }
[void]$im.AppendLine('')
[void]$im.AppendLine('## Notes (paste into the Notes field)')
[void]$im.AppendLine('')
[void]$im.AppendLine('```')
[void]$im.Append($notes.ToString())
[void]$im.AppendLine('```')
[void]$im.AppendLine('')
[void]$im.AppendLine('## Related items to link')
[void]$im.AppendLine('')
foreach ($r in $related) { [void]$im.AppendLine("- $($r.Relationship): $($r.Name)") }
[void]$im.AppendLine('')
[void]$im.AppendLine('## Passwords to create (as separate, linked Password entries)')
[void]$im.AppendLine('')
foreach ($p in $passwords) { [void]$im.AppendLine("- $($p.Name) - $($p.Note)") }
[void]$im.AppendLine('')
[void]$im.AppendLine('## Manual fields (not visible from Windows)')
[void]$im.AppendLine('')
foreach ($m in @($manual | Select-Object -Unique)) { [void]$im.AppendLine("- [ ] $m") }
Write-KitText -Path (Join-Path $itDir 'ITGLUE-CONFIGURATION.md') -Text $im.ToString()

#endregion

#region ---------------------------------------------------------------- Verify against source discovery

$verifyRows = New-Object System.Collections.ArrayList
if ($CompareTo) {
    Write-Host '[ Verifying against source discovery ]' -ForegroundColor Cyan
    try {
        $src = $null
        $item = Get-Item -LiteralPath $CompareTo -ErrorAction Stop
        $dir = $item.FullName
        if (-not $item.PSIsContainer) {
            if ($item.Extension -eq '.zip') {
                $dir = Join-Path $rawDir 'source-discovery'
                Expand-KitZip -ZipPath $item.FullName -Destination $dir
                $inner = Get-ChildItem -LiteralPath $dir -Directory | Select-Object -First 1
                if ($inner) { $dir = $inner.FullName }
            } else { $dir = $item.DirectoryName }
        }
        $jp = Join-Path $dir 'discovery.json'
        if ($item.Extension -eq '.json') { $jp = $item.FullName }
        $src = Read-KitJson -Path $jp

        function Add-Verify { param($Area, $Item, $Result, $Detail) [void]$verifyRows.Add((New-Object PSObject -Property ([ordered]@{ Area = $Area; Item = $Item; Result = $Result; Detail = $Detail }))) }
        $roleSkip = 'print$','prnproc$','CertEnroll','NETLOGON','SYSVOL','REMINST'
        $newShares = @{}; foreach ($s in @($D['Shares'] | Where-Object { $_ -and $_.Name })) { $newShares[$s.Name] = $s }
        foreach ($s in @($src.Shares.Shares | Where-Object { $_.Name -and $roleSkip -notcontains $_.Name })) {
            if (-not $newShares.ContainsKey($s.Name)) { Add-Verify 'Shares' $s.Name 'Missing' "Source path $($s.Path)"; continue }
            $n = $newShares[$s.Name]
            $srcPerm = @($s.SharePermissions | ForEach-Object { '{0}:{1}:{2}' -f $_.AccountName, $_.AccessControlType, $_.AccessRight }) | Sort-Object
            $newPerm = @($n.SharePermissions) | Sort-Object
            $diff = @(Compare-Object -ReferenceObject @($srcPerm) -DifferenceObject @($newPerm) -ErrorAction SilentlyContinue)
            $srcNtfs = @($s.NtfsPermissions | Where-Object { -not $_.IsInherited } | ForEach-Object { '{0}:{1}:{2}' -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights }) | Sort-Object -Unique
            $newNtfs = @($n.RootNtfs) | Sort-Object -Unique
            $ntfsMissing = @($srcNtfs | Where-Object { $newNtfs -notcontains $_ })
            $res = 'OK'; $det = "now at $($n.Path)"
            if ($diff.Count) { $res = 'Diff'; $det += "; share permissions differ: " + (($diff | ForEach-Object { "$($_.SideIndicator)$($_.InputObject)" }) -join ', ') }
            if ($ntfsMissing.Count) { $res = 'Diff'; $det += "; root NTFS entries not found: " + ($ntfsMissing -join ', ') }
            Add-Verify 'Shares' $s.Name $res $det
        }
        $newRoles = @($D['Roles'] | ForEach-Object { $_.Name })
        foreach ($r in @($src.Roles | Where-Object { $_.FeatureType -eq 'Role' -and $_.Name -in 'AD-Domain-Services','DNS','DHCP','FS-FileServer','Print-Services','FS-Resource-Manager','FS-DFS-Namespace','FS-DFS-Replication','Web-Server' })) {
            Add-Verify 'Roles' $r.Name $(if ($newRoles -contains $r.Name) { 'OK' } else { 'Missing' }) $r.DisplayName
        }
        $newPrinters = @($D['Print'] | ForEach-Object { $_.Name })
        foreach ($p in @($src.Print.Printers | Where-Object { $_ })) { Add-Verify 'Printers' $p.Name $(if ($newPrinters -contains $p.Name) { 'OK' } else { 'Missing' }) "Share $($p.ShareName), driver $($p.DriverName)" }
        $newScopes = @{}; if ($D['Dhcp']) { foreach ($sc in @($D['Dhcp'].Scopes | Where-Object { $_ -and $_.ScopeId })) { $newScopes[$sc.ScopeId] = $sc } }
        foreach ($sc in @($src.Dhcp.Scopes | Where-Object { $_ -and $_.ScopeId })) {
            if ($newScopes.ContainsKey($sc.ScopeId)) { Add-Verify 'DHCP' $sc.ScopeId 'OK' "state on new server: $($newScopes[$sc.ScopeId].State)" }
            else { Add-Verify 'DHCP' $sc.ScopeId 'Missing' $sc.Name }
        }
        $newTasks = @($D['ScheduledTasks'] | ForEach-Object { $_.Task })
        foreach ($t in @($src.ScheduledTasks | Where-Object { $_ })) {
            $name = "$($t.TaskPath)$($t.TaskName)"
            Add-Verify 'Scheduled tasks' $name $(if ($newTasks -contains $name) { 'OK' } else { 'Missing' }) "run as $($t.RunAsUser)"
        }
        $newApps = @($D['Software'] | ForEach-Object { ([string]$_.Name).Trim() })
        foreach ($a in @($src.Applications | Where-Object { $_.Publisher -notmatch '^Microsoft' })) {
            if ($newApps -notcontains ([string]$a.Name).Trim()) { Add-Verify 'Applications' $a.Name 'Not on new server' "$($a.Publisher) $($a.Version) - confirm it was meant to move" }
        }
        foreach ($k in @($src.KnownApplications | Where-Object { $_ })) { Add-Verify 'Hosted applications' $k.Application 'Manual' $k.MigrationNote }
        Add-LedgerNote -Name 'Verify against source discovery' -Status 'Collected' -Detail "$($verifyRows.Count) checks against $($src.Identity.NetBIOS)"
    } catch {
        Add-LedgerNote -Name 'Verify against source discovery' -Status 'Failed' -Detail $_.Exception.Message
        Write-Host ("  [!] Verify failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
    }
}

#endregion

#region ---------------------------------------------------------------- Output

Write-Host '[ Writing output ]' -ForegroundColor Cyan
foreach ($pair in @(
    @('checklist', $check), @('software', $D['Software']), @('services', $D['Services'].All), @('services-auto-stopped', $D['Services'].AutoStopped),
    @('volumes', $D['Storage'].Volumes), @('physical-disks', $hw.PhysicalDisks), @('network-adapters', $hw.NetworkAdapters), @('memory-modules', $hw.MemoryModules),
    @('hotfixes', $hw.LastHotfixes), @('agents', $hw.Agents), @('vss-writers', $hw.VssWriters), @('scheduled-tasks', $D['ScheduledTasks']),
    @('event-top-errors', $D['EventHealth'].TopErrors), @('shutdowns-30d', $D['EventHealth'].Shutdowns30d), @('roles-features', $D['Roles']),
    @('hyperv-vms', $D['HyperV'].VMs), @('hyperv-disks', $D['HyperV'].Disks), @('hyperv-switches', $D['HyperV'].Switches), @('hyperv-vm-nics', $D['HyperV'].VMNics),
    @('hyperv-checkpoints', $D['HyperV'].Checkpoints), @('shares', $D['Shares']), @('verify', $verifyRows))) {
    try { Save-KitCsv -Name $pair[0] -Rows $pair[1] } catch { }
}

$cm = New-Object System.Text.StringBuilder
[void]$cm.AppendLine("# Baseline checklist - $env:COMPUTERNAME")
[void]$cm.AppendLine('')
[void]$cm.AppendLine("$(Get-Date -Format 'yyyy-MM-dd HH:mm'), Migration toolkit v$(Get-KitVersion). $pass pass, $warn warn, $man manual. Walk the Manual rows in the BMC / on site.")
[void]$cm.AppendLine('')
[void]$cm.AppendLine('| Area | Check | Result | Detail | Good looks like |')
[void]$cm.AppendLine('|---|---|---|---|---|')
foreach ($c in $check) { [void]$cm.AppendLine(('| {0} | {1} | **{2}** | {3} | {4} |' -f $c.Area, $c.Check, $c.Result, (ConvertTo-MdCell $c.Detail 400), $c.GoodLooksLike)) }
Write-KitText -Path (Join-Path $outDir 'CHECKLIST.md') -Text $cm.ToString()

$bm = New-Object System.Text.StringBuilder
[void]$bm.AppendLine("# Baseline - $env:COMPUTERNAME")
[void]$bm.AppendLine('')
[void]$bm.AppendLine('```')
[void]$bm.Append($notes.ToString())
[void]$bm.AppendLine('```')
[void]$bm.AppendLine('')
[void]$bm.AppendLine('- Checklist: CHECKLIST.md')
[void]$bm.AppendLine('- ITGlue: itglue\ITGLUE-CONFIGURATION.md (and itglue-configuration.json for the browser fill)')
if ($CompareTo) { [void]$bm.AppendLine('- Migration verification: VERIFY.md') }
Write-KitText -Path (Join-Path $outDir 'BASELINE.md') -Text $bm.ToString()

if ($CompareTo) {
    $vm = New-Object System.Text.StringBuilder
    [void]$vm.AppendLine("# Migration verification - $env:COMPUTERNAME vs source discovery")
    [void]$vm.AppendLine('')
    $bad = @($verifyRows | Where-Object { $_.Result -in 'Missing','Diff' }).Count
    [void]$vm.AppendLine("$(@($verifyRows).Count) checks, $bad missing or different. Shares compare share permissions and explicit root NTFS entries only; deep ACLs travel with robocopy /COPYALL.")
    [void]$vm.AppendLine('')
    [void]$vm.AppendLine('| Area | Item | Result | Detail |')
    [void]$vm.AppendLine('|---|---|---|---|')
    foreach ($r in ($verifyRows | Sort-Object Area, Result)) { [void]$vm.AppendLine(('| {0} | {1} | **{2}** | {3} |' -f $r.Area, (ConvertTo-MdCell $r.Item), $r.Result, (ConvertTo-MdCell $r.Detail 300))) }
    Write-KitText -Path (Join-Path $outDir 'VERIFY.md') -Text $vm.ToString()
}

[void](Save-KitSection -Key 'Checklist' -Object $check)
if ($CompareTo) { [void](Save-KitSection -Key 'Verify' -Object $verifyRows) }
[void](Save-KitSection -Key 'Meta' -Object (New-Object PSObject -Property ([ordered]@{
    KitVersion = Get-KitVersion; ScriptName = 'Invoke-ServerBaseline.ps1'; CollectedAt = (Get-Date).ToString('o')
    CollectedBy = "$env:USERDOMAIN\$env:USERNAME"; OSRelease = $osInfo.Release; PowerShell = $osInfo.PSVersion; CompareTo = $CompareTo })))
[void](Save-KitSection -Key 'CollectionLedger' -Object $Kit.Ledger)
Write-KitLedgerMd -Path (Join-Path $outDir 'LEDGER.md') -Title "$env:COMPUTERNAME (baseline)"
try { Write-KitCombinedJson -Path (Join-Path $outDir 'baseline.json') } catch { Write-Host ("  [!] Combined JSON failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow }
[void](New-KitClaudeBundle -Purpose 'New server baseline and ITGlue documentation')
Copy-Item -LiteralPath (Join-Path $itDir 'ITGLUE-CONFIGURATION.md'), (Join-Path $itDir 'itglue-configuration.json') -Destination (Join-Path $outDir 'CLAUDE-BUNDLE') -Force

Stop-Transcript | Out-Null
$zip = $null
if (-not $NoZip) { try { $zip = "$outDir.zip"; Save-KitZip -Folder $outDir -ZipPath $zip } catch { $zip = $null } }

Write-Host ''
Write-Host 'Baseline complete.' -ForegroundColor Green
Write-Host ("Output   : {0}" -f $outDir)
if ($zip) { Write-Host ("Zip      : {0}" -f $zip) }
Write-Host ("Checklist: {0} pass, {1} warn, {2} manual  (CHECKLIST.md)" -f $pass, $warn, $man)
Write-Host ("ITGlue   : itglue\ITGLUE-CONFIGURATION.md ({0} manual field(s))" -f @($manual | Select-Object -Unique).Count)
if ($CompareTo) { Write-Host ("Verify   : VERIFY.md ({0} missing or different)" -f @($verifyRows | Where-Object { $_.Result -in 'Missing','Diff' }).Count) }

#endregion
