#Requires -Version 4.0
<#
    MigrationKit.psm1 - shared library for the Migration toolkit.

    Every function here must run on Windows PowerShell 4.0 (Server 2012 R2) through 5.1
    (Server 2016 / 2019 / 2022 / 2025). Rules:
      - no classes, no ::new(), no ternary / null-coalescing operators
      - 5.x-only cmdlets only behind Get-Command checks, with a 4.0 fallback
      - zips through System.IO.Compression.ZipFile, JSON through the kit writer/reader
#>

$script:KitVersion = '2.0.0'
$script:Run        = $null

#region ------------------------------------------------------------ Basics

function Get-KitVersion { $script:KitVersion }

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ModulePresent {
    param([string]$Name)
    [bool](Get-Module -ListAvailable -Name $Name -ErrorAction SilentlyContinue)
}

function Test-CmdletParameter {
    param([string]$Cmdlet, [string]$Parameter)
    $c = Get-Command $Cmdlet -ErrorAction SilentlyContinue
    if (-not $c) { return $false }
    $c.Parameters.ContainsKey($Parameter)
}

function Get-CimCompat {
    <#
      Get-CimInstance with a Get-WmiObject fallback. CIM is present on PowerShell 3.0+, but
      WinRM/CIM can be broken on old builds; WMI (DCOM) still answers there.
    #>
    param(
        [Parameter(Mandatory=$true)][string]$ClassName,
        [string]$Filter,
        [string]$Namespace = 'root\cimv2'
    )
    $p = @{ ClassName = $ClassName; Namespace = $Namespace; ErrorAction = 'Stop' }
    if ($Filter) { $p['Filter'] = $Filter }
    try { return Get-CimInstance @p }
    catch {
        $w = @{ Class = $ClassName; Namespace = $Namespace; ErrorAction = 'SilentlyContinue' }
        if ($Filter) { $w['Filter'] = $Filter }
        return Get-WmiObject @w
    }
}

function Get-KitOsInfo {
    <# Maps the build number to a Windows Server release. Used to gate features per OS. #>
    $os = Get-CimCompat -ClassName Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0
    try { $build = [int]$os.BuildNumber } catch { }
    $release = 'Unknown'
    if     ($build -ge 26100) { $release = '2025' }
    elseif ($build -ge 20348) { $release = '2022' }
    elseif ($build -ge 17763) { $release = '2019' }
    elseif ($build -ge 14393) { $release = '2016' }
    elseif ($build -ge 9600)  { $release = '2012 R2' }
    elseif ($build -ge 9200)  { $release = '2012' }
    elseif ($build -gt 0)     { $release = 'Pre-2012' }
    $isServer = ($os.ProductType -ne 1)
    if (-not $isServer) { $release = "Client ($($os.Caption))" }
    New-Object PSObject -Property ([ordered]@{
        Caption       = $os.Caption
        Build         = $build
        UBR           = $cv.UBR
        Release       = $release
        IsServer      = $isServer
        IsLegacy      = ($build -gt 0 -and $build -le 9600)
        PSVersion     = $PSVersionTable.PSVersion.ToString()
        PSMajor       = $PSVersionTable.PSVersion.Major
    })
}

function Get-TimeZoneCompat {
    if (Get-Command Get-TimeZone -ErrorAction SilentlyContinue) { return (Get-TimeZone).Id }
    (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -ErrorAction SilentlyContinue).TimeZoneKeyName
}

function Get-AllocationUnitSize {
    param([string]$DriveLetter)
    if ([string]::IsNullOrWhiteSpace($DriveLetter)) { return $null }
    $out = & fsutil.exe fsinfo ntfsinfo "$DriveLetter`:" 2>$null
    foreach ($line in $out) {
        if ($line -match 'Bytes Per Cluster\s*:\s*(\d+)') { return [int]$Matches[1] }
    }
    return $null
}

function Get-ServiceStartTypeCompat {
    param([string]$Name)
    (Get-CimCompat -ClassName Win32_Service -Filter "Name='$Name'").StartMode
}

function Get-LocalAccountsCompat {
    <# LocalAccounts module (5.1) when present, WinNT ADSI provider otherwise (2012 R2). #>
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        return New-Object PSObject -Property ([ordered]@{
            Method             = 'LocalAccounts module'
            Users              = @(Get-LocalUser -ErrorAction SilentlyContinue |
                                   Select-Object Name, Enabled, LastLogon, PasswordLastSet, PasswordNeverExpires, Description)
            Administrators     = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
                                   Select-Object Name, PrincipalSource, ObjectClass)
            RemoteDesktopUsers = @(Get-LocalGroupMember -Group 'Remote Desktop Users' -ErrorAction SilentlyContinue |
                                   Select-Object Name, PrincipalSource, ObjectClass)
            Groups             = @(Get-LocalGroup -ErrorAction SilentlyContinue | Select-Object Name, Description)
        })
    }

    $computer = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
    $users = foreach ($child in $computer.Children) {
        if ($child.SchemaClassName -ne 'User') { continue }
        $flags = 0;   try { $flags = [int]$child.UserFlags[0] } catch { }
        $last = $null; try { $last = $child.LastLogin[0] } catch { }
        New-Object PSObject -Property ([ordered]@{
            Name                 = [string]$child.Name[0]
            Description          = [string]$child.Description[0]
            Enabled              = -not [bool]($flags -band 0x0002)
            PasswordNeverExpires = [bool]($flags -band 0x10000)
            LastLogon            = $last
        })
    }
    $groups = foreach ($child in $computer.Children) {
        if ($child.SchemaClassName -ne 'Group') { continue }
        New-Object PSObject -Property ([ordered]@{ Name = [string]$child.Name[0]; Description = [string]$child.Description[0] })
    }
    New-Object PSObject -Property ([ordered]@{
        Method             = 'WinNT ADSI provider (PowerShell 4.0 fallback)'
        Users              = @($users)
        Administrators     = @(Get-LocalGroupMembersAdsi -GroupName 'Administrators')
        RemoteDesktopUsers = @(Get-LocalGroupMembersAdsi -GroupName 'Remote Desktop Users')
        Groups             = @($groups)
    })
}

function Get-LocalGroupMembersAdsi {
    param([string]$GroupName)
    try {
        $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$GroupName,group"
        @($grp.Invoke('Members')) | ForEach-Object {
            $path  = [string]$_.GetType().InvokeMember('ADsPath','GetProperty',$null,$_,$null)
            $class = [string]$_.GetType().InvokeMember('Class','GetProperty',$null,$_,$null)
            $trimmed = $path -replace '^WinNT://',''
            $source = 'Domain'
            if ($trimmed -like "$env:COMPUTERNAME/*") { $source = 'Local' }
            New-Object PSObject -Property ([ordered]@{ Name = $trimmed; PrincipalSource = $source; ObjectClass = $class })
        }
    } catch { }
}

function Get-RegistryUninstall {
    param([string]$Path)
    Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object @{n='Name';e={$_.DisplayName}},
                      @{n='Version';e={$_.DisplayVersion}},
                      @{n='Publisher';e={$_.Publisher}},
                      @{n='InstallDate';e={$_.InstallDate}},
                      @{n='InstallLocation';e={$_.InstallLocation}},
                      @{n='UninstallString';e={$_.UninstallString}}
}

function Get-InstalledSoftware {
    <# 64-bit and 32-bit (WOW6432Node) machine-wide installs, de-duplicated. #>
    $paths = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
               'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $apps = foreach ($p in $paths) { Get-RegistryUninstall -Path $p }
    @($apps | Sort-Object Name, Version -Unique)
}

function Get-PendingReboot {
    $r = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r += 'CBS' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r += 'WindowsUpdate' }
    $pfr = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($pfr) { $r += 'PendingFileRename' }
    New-Object PSObject -Property ([ordered]@{ Pending = ($r.Count -gt 0); Reasons = ($r -join ', ') })
}

#endregion

#region ------------------------------------------------------------ Run state, ledger, references

function New-KitRun {
    <#
      Creates the output folder layout and the shared run state. Returns the state object;
      the calling script keeps it as $Kit and reads $Kit.Data etc. (same references).
    #>
    param(
        [Parameter(Mandatory=$true)][string]$OutputPath,
        [Parameter(Mandatory=$true)][string]$Kind,        # Discovery | Baseline | ...
        [string]$ComputerName = $env:COMPUTERNAME
    )
    $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outDir = Join-Path $OutputPath ("{0}-{1}-{2}" -f $ComputerName, $Kind, $stamp)
    foreach ($d in @($outDir, (Join-Path $outDir 'raw'), (Join-Path $outDir 'sections'), (Join-Path $outDir 'csv'))) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
    $script:Run = New-Object PSObject -Property ([ordered]@{
        Kind        = $Kind
        Stamp       = $stamp
        OutDir      = $outDir
        RawDir      = (Join-Path $outDir 'raw')
        SectionDir  = (Join-Path $outDir 'sections')
        CsvDir      = (Join-Path $outDir 'csv')
        Data        = [ordered]@{}
        Ledger      = New-Object System.Collections.ArrayList
        References  = New-Object System.Collections.ArrayList
        Identity    = $null
        SectionSeq  = 0
        StartedAt   = Get-Date
    })
    $script:Run
}

function Get-KitRun { $script:Run }

function Set-KitIdentity {
    <# Builds the identity tokens (name, FQDN, IPv4s, aliases) everything cross-references. #>
    $cs   = Get-CimCompat -ClassName Win32_ComputerSystem
    $ips  = @()
    if (Get-Command Get-NetIPAddress -ErrorAction SilentlyContinue) {
        $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                 Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -ExpandProperty IPAddress)
    }
    $fqdn = $env:COMPUTERNAME
    if ($cs.PartOfDomain -and $cs.Domain) { $fqdn = "$env:COMPUTERNAME.$($cs.Domain)" }
    $aliases = @()
    if ($cs.PartOfDomain -and (Get-Command netdom.exe -ErrorAction SilentlyContinue)) {
        try {
            $raw = & netdom.exe computername $env:COMPUTERNAME /enum 2>$null
            $aliases = @($raw | Where-Object { $_ -match '^\s*[A-Za-z0-9][A-Za-z0-9\-]*(\.[A-Za-z0-9\-]+)+\s*$' } |
                         ForEach-Object { $_.Trim() } | Where-Object { $_ -ne $fqdn })
        } catch { }
    }
    $tokens = @(@($env:COMPUTERNAME, $fqdn) + $ips + $aliases | Where-Object { $_ } | Select-Object -Unique)
    $id = New-Object PSObject -Property ([ordered]@{
        NetBIOS   = $env:COMPUTERNAME
        FQDN      = $fqdn
        Domain    = $(if ($cs.PartOfDomain) { $cs.Domain } else { $null })
        Workgroup = $(if (-not $cs.PartOfDomain) { $cs.Domain } else { $null })
        IPv4      = $ips
        Aliases   = $aliases
        AllTokens = $tokens
    })
    # Precompiled matcher: whole-token match so SRV1 does not match SRV10 and 10.0.0.1 not 10.0.0.12
    $alts = @($tokens | Sort-Object Length -Descending | ForEach-Object { [regex]::Escape($_) })
    $script:IdentityRegex = $null
    if ($alts.Count -gt 0) {
        $pattern = '(?<![A-Za-z0-9\-\.])(' + ($alts -join '|') + ')(?![A-Za-z0-9\-]|\.\d)'
        $script:IdentityRegex = New-Object System.Text.RegularExpressions.Regex -ArgumentList $pattern, ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    if ($script:Run) { $script:Run.Identity = $id; $script:Run.Data['Identity'] = $id }
    $id
}

function Test-HostReference {
    <# Returns the identity token found in the text, or $null. #>
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text) -or -not $script:IdentityRegex) { return $null }
    $m = $script:IdentityRegex.Match($Text)
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Add-Reference {
    <#
      Records something in the environment that points at this server. The single most
      important output of discovery. Severity: Blocker | High | Medium | Low | Info
    #>
    param(
        [Parameter(Mandatory=$true)][string]$SourceType,
        [Parameter(Mandatory=$true)][string]$Location,
        [string]$Value,
        [string]$MatchedOn,
        [ValidateSet('Blocker','High','Medium','Low','Info')][string]$Severity = 'Medium',
        [string]$Remediation
    )
    if (-not $script:Run) { return }
    [void]$script:Run.References.Add((New-Object PSObject -Property ([ordered]@{
        Severity    = $Severity
        SourceType  = $SourceType
        Location    = $Location
        Value       = $Value
        MatchedOn   = $MatchedOn
        Remediation = $Remediation
    })))
}

function Invoke-Collector {
    <#
      Runs a collector. Records status, timing and errors in the ledger, stores the result
      under Data[$Key] and immediately writes sections\NN-Key.json, so a later crash or a
      serialization problem cannot cost the sections already collected.
      Status: Collected | Skipped | Failed | Empty | Partial
    #>
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Key,
        [Parameter(Mandatory=$true)][scriptblock]$Body,
        [scriptblock]$Precondition = { $true },
        [string]$SkipReason = 'Not applicable to this server',
        [string]$Fidelity
    )
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $status = 'Collected'; $detail = ''
    $result = $null
    try {
        if (-not (& $Precondition)) {
            $status = 'Skipped'; $detail = $SkipReason
        }
        else {
            Write-Host ("  [*] {0}" -f $Name) -ForegroundColor Gray
            $result = & $Body
            if ($null -eq $result -or ($result -is [array] -and $result.Count -eq 0)) {
                $status = 'Empty'; $detail = 'Collector ran, returned nothing'
            }
        }
    }
    catch {
        $status = 'Failed'
        $detail = $_.Exception.Message
        Write-Host ("  [!] {0} -- {1}" -f $Name, $detail) -ForegroundColor Yellow
    }
    $sw.Stop()
    $script:Run.Data[$Key] = $result

    $saved = ''
    if ($status -in 'Collected','Empty') {
        $saved = Save-KitSection -Key $Key -Object $result
        if ($saved -and $saved -ne 'ok') {
            $status = 'Partial'
            $detail = (($detail, "JSON: $saved") | Where-Object { $_ }) -join '; '
        }
    }
    if ($Fidelity -and $status -eq 'Collected') { $detail = (($detail, $Fidelity) | Where-Object { $_ }) -join '; ' }

    [void]$script:Run.Ledger.Add((New-Object PSObject -Property ([ordered]@{
        Collector = $Name
        Key       = $Key
        Status    = $status
        Seconds   = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        Detail    = $detail
    })))
}

function Add-LedgerNote {
    <# Adds a ledger row for work that is not a collector (exports, zips, companions). #>
    param([string]$Name, [string]$Status, [string]$Detail)
    if (-not $script:Run) { return }
    [void]$script:Run.Ledger.Add((New-Object PSObject -Property ([ordered]@{
        Collector = $Name; Key = ''; Status = $Status; Seconds = 0; Detail = $Detail })))
}

#endregion

#region ------------------------------------------------------------ JSON (PS 4.0 safe)

function ConvertTo-SafeTree {
    <#
      Flattens any object graph to primitives, ordered dictionaries and arrays. Strips the
      PSPath/PSDrive/PSProvider baggage that made PowerShell 4.0 ConvertTo-Json run forever
      or silently null whole sections. Depth and item caps keep every section bounded.
    #>
    param($Obj, [int]$Depth = 0, [int]$MaxDepth = 8, [int]$MaxItems = 5000)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [string]) { return [regex]::Replace([string]$Obj, '[\x00-\x08\x0B\x0C\x0E-\x1F]', ' ') }
    if ($Obj -is [char]) { return [string]$Obj }
    if ($Obj -is [datetime]) { return $Obj.ToString('o') }
    if ($Obj -is [timespan]) { return $Obj.ToString() }
    if ($Obj -is [enum]) { return $Obj.ToString() }
    if ($Obj -is [guid]) { return $Obj.ToString() }
    if ($Obj -is [System.Net.IPAddress]) { return $Obj.IPAddressToString }
    if ($Obj -is [bool] -or $Obj -is [decimal] -or $Obj.GetType().IsPrimitive) { return $Obj.PSObject.BaseObject }
    if ($Obj -is [byte[]]) { return [BitConverter]::ToString($Obj) }
    if ($Depth -ge $MaxDepth) { return [string]$Obj }
    if ($Obj -is [System.Collections.IDictionary]) {
        $o = [ordered]@{}
        foreach ($k in @($Obj.Keys)) {
            try { $o[[string]$k] = ConvertTo-SafeTree -Obj $Obj[$k] -Depth ($Depth + 1) -MaxDepth $MaxDepth -MaxItems $MaxItems }
            catch { $o[[string]$k] = '<unreadable>' }
        }
        return $o
    }
    if ($Obj -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.ArrayList
        $count = 0
        try {
            foreach ($i in $Obj) {
                if ($count -ge $MaxItems) { [void]$list.Add("<truncated: more than $MaxItems items>"); break }
                [void]$list.Add((ConvertTo-SafeTree -Obj $i -Depth ($Depth + 1) -MaxDepth $MaxDepth -MaxItems $MaxItems))
                $count++
            }
        } catch { [void]$list.Add('<enumeration failed>') }
        return ,($list.ToArray())
    }
    # PSCustomObject, Selected.*, CIM and WMI instances: take their properties. Any other .NET
    # object becomes its string form so a stray rich object cannot drag in a huge graph.
    $tn = [string]$Obj.PSObject.TypeNames[0]
    $isBag = ($tn -eq 'System.Management.Automation.PSCustomObject' -or $tn -like 'Selected.*' -or
              $tn -like 'Microsoft.Management.Infrastructure.CimInstance*' -or $Obj -is [System.Management.ManagementBaseObject] -or
              $tn -eq 'System.Management.Automation.PSObject')
    if (-not $isBag) { try { return [string]$Obj } catch { return ('<{0}>' -f $Obj.GetType().FullName) } }
    $o = [ordered]@{}
    $props = @($Obj.PSObject.Properties | Where-Object {
        ([string]$_.MemberType) -in 'NoteProperty','Property','AliasProperty','ScriptProperty' -and $_.Name -notlike '__*' -and
        $_.Name -notmatch '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider|PSComputerName|CimClass|CimInstanceProperties|CimSystemProperties|RunspaceId)$'
    })
    if ($props.Count -eq 0) { try { return [string]$Obj } catch { return ('<{0}>' -f $Obj.GetType().FullName) } }
    foreach ($p in $props) {
        try { $o[$p.Name] = ConvertTo-SafeTree -Obj $p.Value -Depth ($Depth + 1) -MaxDepth $MaxDepth -MaxItems $MaxItems }
        catch { $o[$p.Name] = '<unreadable>' }
    }
    return $o
}

function ConvertTo-KitJsonString {
    <# Escapes a string for JSON. String.Replace chains keep this fast on large script bodies. #>
    param([string]$s)
    if ($null -eq $s) { return '""' }
    $s = $s.Replace('\','\\').Replace('"','\"').Replace("`r",'\r').Replace("`n",'\n').Replace("`t",'\t')
    if ($s -match '[\x00-\x1F]') {
        $s = [regex]::Replace($s, '[\x00-\x1F]', [System.Text.RegularExpressions.MatchEvaluator]{ param($m) '\u{0:x4}' -f [int][char]$m.Value })
    }
    '"' + $s + '"'
}

function ConvertTo-KitJson {
    <#
      Hand-rolled JSON writer for a safe tree. Deterministic, no depth limit surprises, and
      identical output on PowerShell 4.0 and 5.1, which is what fixes the 4.0 data loss.
    #>
    param($Tree, [int]$Indent = 0)
    $pad  = '  ' * $Indent
    $pad1 = '  ' * ($Indent + 1)
    if ($null -eq $Tree) { return 'null' }
    if ($Tree -is [string]) { return (ConvertTo-KitJsonString $Tree) }
    if ($Tree -is [bool]) { if ($Tree) { return 'true' } else { return 'false' } }
    if ($Tree -is [double] -or $Tree -is [single]) {
        if ([double]::IsNaN($Tree) -or [double]::IsInfinity($Tree)) { return 'null' }
        return $Tree.ToString('R', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Tree -is [decimal] -or $Tree.GetType().IsPrimitive) { return ([string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0}', $Tree)) }
    if ($Tree -is [System.Collections.IDictionary]) {
        if ($Tree.Count -eq 0) { return '{}' }
        $parts = New-Object System.Collections.ArrayList
        foreach ($k in $Tree.Keys) {
            [void]$parts.Add(('{0}{1}: {2}' -f $pad1, (ConvertTo-KitJsonString ([string]$k)), (ConvertTo-KitJson -Tree $Tree[$k] -Indent ($Indent + 1))))
        }
        return ("{`r`n" + ($parts -join ",`r`n") + "`r`n$pad}")
    }
    if ($Tree -is [System.Collections.IEnumerable]) {
        $items = @($Tree)
        if ($items.Count -eq 0) { return '[]' }
        $parts = New-Object System.Collections.ArrayList
        foreach ($i in $items) { [void]$parts.Add(($pad1 + (ConvertTo-KitJson -Tree $i -Indent ($Indent + 1)))) }
        return ("[`r`n" + ($parts -join ",`r`n") + "`r`n$pad]")
    }
    return (ConvertTo-KitJsonString ([string]$Tree))
}

function Write-KitText {
    <# Writes UTF-8 with BOM, identical on PS 4.0 and 5.1. #>
    param([Parameter(Mandatory=$true)][string]$Path, [AllowEmptyString()][string]$Text)
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $true))
}

function Read-KitJson {
    <#
      Reads a JSON file into PSObjects. PowerShell 4.0 ConvertFrom-Json fails on documents
      over ~2 MB (JavaScriptSerializer default MaxJsonLength), which a real discovery.json
      exceeds, so on 4.0 the serializer is called directly with the limit raised.
    #>
    param([Parameter(Mandatory=$true)][string]$Path, [switch]$UseSerializer)
    $text = [IO.File]::ReadAllText($Path)
    if ($PSVersionTable.PSVersion.Major -ge 5 -and -not $UseSerializer -and -not $env:MIGRATIONKIT_PS4_JSON) { return ($text | ConvertFrom-Json) }
    Add-Type -AssemblyName System.Web.Extensions
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength  = [int]::MaxValue
    $ser.RecursionLimit = 256
    ConvertTo-KitPSObject ($ser.DeserializeObject($text))
}

function ConvertTo-KitPSObject {
    param($Node)
    if ($null -eq $Node) { return $null }
    if ($Node -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}
        foreach ($k in $Node.Keys) { $h[$k] = ConvertTo-KitPSObject $Node[$k] }
        return (New-Object PSObject -Property $h)
    }
    if ($Node -is [string]) { return $Node }
    if ($Node -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.ArrayList
        foreach ($i in $Node) { [void]$list.Add((ConvertTo-KitPSObject $i)) }
        return ,($list.ToArray())
    }
    return $Node
}

function Save-KitSection {
    <#
      Writes sections\NN-Key.json and verifies it parses. Returns 'ok' or a reason.
      If JSON cannot be produced the section is written as CliXml instead, so nothing is lost.
    #>
    param([Parameter(Mandatory=$true)][string]$Key, $Object)
    $script:Run.SectionSeq++
    $base = Join-Path $script:Run.SectionDir ('{0:D2}-{1}' -f $script:Run.SectionSeq, $Key)
    try {
        $json = ConvertTo-KitJson -Tree (ConvertTo-SafeTree -Obj $Object)
        Write-KitText -Path "$base.json" -Text $json
        try { [void](Read-KitJson -Path "$base.json") }
        catch {
            try { $Object | Export-Clixml -Path "$base.clixml" -Depth 6 } catch { }
            return ("written but failed to re-read ({0}); CliXml copy saved" -f $_.Exception.Message)
        }
        return 'ok'
    }
    catch {
        try { $Object | Export-Clixml -Path "$base.clixml" -Depth 6 } catch { }
        return ("serialization failed ({0}); CliXml copy saved" -f $_.Exception.Message)
    }
}

function Write-KitCombinedJson {
    <#
      Assembles one combined JSON file by text concatenation of the per-section files, so the
      whole run is never serialized as a single object graph.
    #>
    param([Parameter(Mandatory=$true)][string]$Path, [hashtable]$Extra)
    $parts = New-Object System.Collections.ArrayList
    $seen  = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $script:Run.SectionDir -Filter '*.json' | Sort-Object Name)) {
        $key = $f.BaseName -replace '^\d+-',''
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $body = [IO.File]::ReadAllText($f.FullName).Trim()
        if (-not $body) { $body = 'null' }
        [void]$parts.Add(('  {0}: {1}' -f (ConvertTo-KitJsonString $key), $body))
    }
    if ($Extra) {
        foreach ($k in $Extra.Keys) {
            [void]$parts.Add(('  {0}: {1}' -f (ConvertTo-KitJsonString $k), (ConvertTo-KitJson -Tree (ConvertTo-SafeTree -Obj $Extra[$k]) -Indent 1)))
        }
    }
    Write-KitText -Path $Path -Text ("{`r`n" + ($parts -join ",`r`n") + "`r`n}")
}

#endregion

#region ------------------------------------------------------------ CSV sidecars

function Save-KitCsv {
    <#
      Writes csv\<Name>.csv. Arrays and nested objects are flattened to "; " joined strings
      so the CSV opens cleanly in Excel. CSV cannot silently null a section, which is why
      it exists alongside the JSON (lesson from the PS 4.0 share-data loss).
    #>
    param([Parameter(Mandatory=$true)][string]$Name, $Rows)
    $rows = @($Rows | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return }
    $flat = foreach ($r in $rows) {
        if ($r -is [string] -or $r.GetType().IsPrimitive) { New-Object PSObject -Property @{ Value = $r }; continue }
        $h = [ordered]@{}
        foreach ($p in $r.PSObject.Properties) {
            if (([string]$p.MemberType) -notin 'NoteProperty','Property','AliasProperty','ScriptProperty' -or $p.Name -like '__*') { continue }
            if ($p.Name -match '^(PSPath|PSParentPath|PSChildName|PSDrive|PSProvider|PSComputerName|CimClass|CimInstanceProperties|CimSystemProperties)$') { continue }
            $v = $p.Value
            if ($null -eq $v) { $h[$p.Name] = '' }
            elseif ($v -is [string]) { $h[$p.Name] = $v }
            elseif ($v -is [datetime]) { $h[$p.Name] = $v.ToString('yyyy-MM-dd HH:mm:ss') }
            elseif ($v -is [System.Collections.IEnumerable]) {
                $h[$p.Name] = (@($v | ForEach-Object {
                    if ($null -eq $_) { '' }
                    elseif ($_ -is [string] -or $_.GetType().IsPrimitive) { [string]$_ }
                    else { (@($_.PSObject.Properties | Where-Object { [string]$_.MemberType -eq 'NoteProperty' } | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ' ') }
                }) -join '; ')
            }
            elseif ($v.GetType().IsPrimitive -or $v -is [decimal] -or $v -is [enum]) { $h[$p.Name] = [string]$v }
            else { $h[$p.Name] = [string]$v }
        }
        New-Object PSObject -Property $h
    }
    try {
        $flat | Export-Csv -Path (Join-Path $script:Run.CsvDir "$Name.csv") -NoTypeInformation -Encoding UTF8
    } catch {
        Write-Host ("  [!] CSV {0}: {1}" -f $Name, $_.Exception.Message) -ForegroundColor Yellow
    }
}

#endregion

#region ------------------------------------------------------------ File system helpers

function Get-PathSizeFast {
    <#
      robocopy list-only sizing. Far faster than Get-ChildItem and handles paths over 260
      characters. /L = list only, nothing is copied.
    #>
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $out = & robocopy.exe $Path NULL /L /E /NJH /BYTES /NFL /NDL /NC /NP /R:0 /W:0 /XJ 2>$null
    $files = $null; $bytes = $null; $dirs = $null
    foreach ($line in $out) {
        if ($line -match '^\s*Dirs\s*:\s+(\d+)')  { $dirs  = [int64]$Matches[1] }
        if ($line -match '^\s*Files\s*:\s+(\d+)') { $files = [int64]$Matches[1] }
        if ($line -match '^\s*Bytes\s*:\s+(\d+)') { $bytes = [int64]$Matches[1] }
    }
    $gb = 0
    if ($bytes) { $gb = [math]::Round($bytes / 1GB, 2) }
    New-Object PSObject -Property ([ordered]@{ Directories = $dirs; Files = $files; Bytes = $bytes; GB = $gb })
}

function Invoke-KitParallel {
    <#
      Runs a scriptblock once per input item on a runspace pool (PS 4.0 compatible; no
      ForEach-Object -Parallel). Returns PSObjects { Item, Result, Error }.
    #>
    param(
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][object[]]$InputObject,
        [Parameter(Mandatory=$true)][scriptblock]$ScriptBlock,
        [int]$Throttle = 4
    )
    if ($InputObject.Count -eq 0) { return @() }
    $pool = [RunspaceFactory]::CreateRunspacePool(1, [math]::Max(1, $Throttle))
    $pool.Open()
    $jobs = New-Object System.Collections.ArrayList
    foreach ($item in $InputObject) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($ScriptBlock.ToString()).AddArgument($item)
        [void]$jobs.Add((New-Object PSObject -Property @{ Item = $item; PS = $ps; Handle = $ps.BeginInvoke() }))
    }
    $results = foreach ($j in $jobs) {
        $res = $null; $err = $null
        try { $res = $j.PS.EndInvoke($j.Handle); if ($j.PS.Streams.Error.Count -gt 0) { $err = [string]$j.PS.Streams.Error[0] } }
        catch { $err = $_.Exception.Message }
        $j.PS.Dispose()
        New-Object PSObject -Property ([ordered]@{ Item = $j.Item; Result = $res; Error = $err })
    }
    $pool.Close(); $pool.Dispose()
    $results
}

function Get-RobocopyLongPaths {
    <#
      Lists files and folders whose full path exceeds $Threshold characters using robocopy
      /L (handles >260 paths, unlike Get-ChildItem on PS 4.0/5.1). Read-only.
    #>
    param([string]$Path, [int]$Threshold = 255, [int]$Max = 500)
    $found = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Path)) { return $found }
    $out = & robocopy.exe $Path NULL /L /E /NJH /NJS /FP /NC /NS /NP /R:0 /W:0 /XJ 2>$null
    foreach ($line in $out) {
        $p = $line.Trim()
        if ($p.Length -gt $Threshold -and $p -match '^[A-Za-z]:\\|^\\\\') {
            [void]$found.Add($p)
            if ($found.Count -ge $Max) { break }
        }
    }
    ,$found
}

function Get-AclSummary {
    <#
      NTFS ACL of a folder, plus (to $Depth levels) every subfolder whose ACL is NOT purely
      inherited. Those explicit/broken-inheritance folders are where migrations go wrong.
    #>
    param([string]$Path, [int]$Depth = 2, [int]$MaxFolders = 300)
    $rows = New-Object System.Collections.ArrayList
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue(@($Path, 0))
    $visited = 0
    while ($queue.Count -gt 0 -and $visited -lt $MaxFolders) {
        $pair = $queue.Dequeue(); $p = $pair[0]; $lvl = $pair[1]
        $visited++
        try {
            $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
            $explicit = @($acl.Access | Where-Object { -not $_.IsInherited })
            if ($lvl -eq 0 -or $explicit.Count -gt 0 -or $acl.AreAccessRulesProtected) {
                [void]$rows.Add((New-Object PSObject -Property ([ordered]@{
                    Path                = $p
                    Level               = $lvl
                    Owner               = $acl.Owner
                    InheritanceDisabled = $acl.AreAccessRulesProtected
                    ExplicitAces        = $explicit.Count
                    Access              = @($acl.Access | ForEach-Object {
                        '{0}:{1}:{2}{3}' -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights, $(if ($_.IsInherited) { ':inherited' } else { '' }) })
                })))
            }
        } catch {
            [void]$rows.Add((New-Object PSObject -Property ([ordered]@{ Path = $p; Level = $lvl; Owner = $null; InheritanceDisabled = $null; ExplicitAces = $null; Access = @("<unreadable: $($_.Exception.Message)>") })))
        }
        if ($lvl -lt $Depth) {
            try {
                foreach ($c in [IO.Directory]::GetDirectories($p)) { $queue.Enqueue(@($c, ($lvl + 1))) }
            } catch { }
        }
    }
    ,$rows
}

function Save-KitZip {
    <# Zips a folder with .NET 4.5 ZipFile (Compress-Archive is PS 5.0+). #>
    param([Parameter(Mandatory=$true)][string]$Folder, [Parameter(Mandatory=$true)][string]$ZipPath)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
    [IO.Compression.ZipFile]::CreateFromDirectory($Folder, $ZipPath, [IO.Compression.CompressionLevel]::Optimal, $true)
}

function Expand-KitZip {
    param([Parameter(Mandatory=$true)][string]$ZipPath, [Parameter(Mandatory=$true)][string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $Destination)
}

#endregion

#region ------------------------------------------------------------ Hardware and documentation facts

function Get-BmcLanConfig {
    <#
      Best-effort read of the baseboard management controller (iDRAC / iLO / XCC / IPMI)
      LAN settings through the in-box Microsoft IPMI driver. Read-only "Get LAN
      Configuration Parameters" (NetFn 0x0C, Cmd 0x02). Physical servers only; VMs and
      boxes without the IPMI driver return $null and the field stays manual.
    #>
    $ipmi = $null
    try { $ipmi = Get-WmiObject -Namespace 'root\wmi' -Class Microsoft_IPMI -ErrorAction Stop | Select-Object -First 1 } catch { return $null }
    if (-not $ipmi) { return $null }

    $get = {
        param($Channel, $Param)
        $in = $ipmi.GetMethodParameters('RequestResponse')
        $in.Command           = [byte]0x02
        $in.Lun               = [byte]0
        $in.NetworkFunction   = [byte]0x0C
        $in.RequestData       = [byte[]]@([byte]$Channel, [byte]$Param, [byte]0, [byte]0)
        $in.RequestDataSize   = [uint32]4
        $in.ResponderAddress  = [byte]0x20
        $out = $ipmi.InvokeMethod('RequestResponse', $in, $null)
        if ($out.CompletionCode -ne 0) { return $null }
        $d = [byte[]]$out.ResponseData
        if ($d.Length -lt 3 -or $d[0] -ne 0) { return $null }
        ,($d[2..($d.Length - 1)])
    }
    foreach ($ch in 1, 2, 3, 8) {
        try {
            $ip = & $get $ch 3
            if (-not $ip -or $ip.Count -lt 4) { continue }
            $ipText = ($ip[0..3] | ForEach-Object { [int]$_ }) -join '.'
            if ($ipText -eq '0.0.0.0') { continue }
            $mac = $null; $src = $null; $mask = $null; $gw = $null
            try { $m = & $get $ch 5;  if ($m.Count -ge 6) { $mac  = ($m[0..5] | ForEach-Object { '{0:X2}' -f $_ }) -join ':' } } catch { }
            try { $s = & $get $ch 4;  if ($s.Count -ge 1) { $src  = switch ($s[0] -band 0x0F) { 1 {'Static'} 2 {'DHCP'} 3 {'BIOS'} default {'Other'} } } } catch { }
            try { $k = & $get $ch 6;  if ($k.Count -ge 4) { $mask = ($k[0..3] | ForEach-Object { [int]$_ }) -join '.' } } catch { }
            try { $g = & $get $ch 12; if ($g.Count -ge 4) { $gw   = ($g[0..3] | ForEach-Object { [int]$_ }) -join '.' } } catch { }
            return New-Object PSObject -Property ([ordered]@{
                Channel = $ch; IPAddress = $ipText; SubnetMask = $mask; Gateway = $gw; MACAddress = $mac; AddressSource = $src
                Method = 'IPMI Get LAN Configuration (Microsoft_IPMI)' })
        } catch { }
    }
    $null
}

function Get-KitHardwareFacts {
    <#
      Facts used to describe a server the same way on the old box (discovery) and the new
      box (baseline / ITGlue): platform, CPU, memory, disks, NICs, firmware, agents.
    #>
    param([string[]]$AgentPatterns = @(
        'Huntress','ThreatLocker','SentinelOne','Sentinel Agent','CrowdStrike','CSFalcon','Sophos','Webroot','Bitdefender',
        'ESET','Malwarebytes','Cylance','Carbon Black','Datto','Kaseya','NinjaRMM','Ninja','N-able','Advanced Monitoring Agent',
        'Windows Agent','ConnectWise','ScreenConnect','Automate','LTService','Atera','Syncro','Action1','Splashtop','TeamViewer',
        'Veeam','Axcient','Acronis','Cove','Backup Manager','ShadowProtect','StorageCraft','Unitrends','Commvault','Arcserve',
        'Windows Server Backup','wbengine','Duo'))

    $cs   = Get-CimCompat -ClassName Win32_ComputerSystem
    $bios = Get-CimCompat -ClassName Win32_BIOS
    $enc  = Get-CimCompat -ClassName Win32_SystemEnclosure | Select-Object -First 1
    $csp  = Get-CimCompat -ClassName Win32_ComputerSystemProduct | Select-Object -First 1
    $cpus = @(Get-CimCompat -ClassName Win32_Processor)
    $dimm = @(Get-CimCompat -ClassName Win32_PhysicalMemory)
    $os   = Get-KitOsInfo

    $platform = 'Physical'
    switch -Regex ("$($cs.Manufacturer) $($cs.Model) $($bios.SerialNumber)") {
        'VMware'                         { $platform = 'VMware VM'; break }
        'Microsoft Corporation.*Virtual' { $platform = 'Hyper-V VM'; break }
        'Xen|HVM domU'                   { $platform = 'Xen VM'; break }
        'Amazon|EC2'                     { $platform = 'AWS EC2'; break }
        'Google'                         { $platform = 'Google Cloud VM'; break }
        'QEMU|KVM|Bochs|Nutanix|AHV'     { $platform = 'KVM/Nutanix VM'; break }
        'VirtualBox'                     { $platform = 'VirtualBox VM'; break }
        'Parallels'                      { $platform = 'Parallels VM'; break }
    }
    if ($platform -eq 'Hyper-V VM' -and (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows Azure')) { $platform = 'Azure VM' }
    $isVm = ($platform -ne 'Physical')

    $physCores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
    $disks = @()
    if (Get-Command Get-PhysicalDisk -ErrorAction SilentlyContinue) {
        $disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
            New-Object PSObject -Property ([ordered]@{
                FriendlyName = $_.FriendlyName; MediaType = [string]$_.MediaType; BusType = [string]$_.BusType
                SizeGB = [math]::Round($_.Size / 1GB, 1); SerialNumber = ([string]$_.SerialNumber).Trim()
                HealthStatus = [string]$_.HealthStatus; OperationalStatus = ($_.OperationalStatus -join ',')
                FirmwareVersion = $_.FirmwareVersion })
        })
    }
    if ($disks.Count -eq 0) {
        $disks = @(Get-CimCompat -ClassName Win32_DiskDrive | ForEach-Object {
            New-Object PSObject -Property ([ordered]@{
                FriendlyName = $_.Model; MediaType = $_.MediaType; BusType = $_.InterfaceType
                SizeGB = [math]::Round($_.Size / 1GB, 1); SerialNumber = ([string]$_.SerialNumber).Trim()
                HealthStatus = $_.Status; OperationalStatus = $_.Status; FirmwareVersion = $_.FirmwareRevision })
        })
    }

    $nics = @()
    if (Get-Command Get-NetAdapter -ErrorAction SilentlyContinue) {
        $nics = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
            $idx = $_.InterfaceIndex
            $ip  = @(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^169\.254\.' })
            $gw  = @(Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
            $dns = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
            $dhcp = (Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
            New-Object PSObject -Property ([ordered]@{
                Name = $_.Name; Description = $_.InterfaceDescription; Status = [string]$_.Status
                MacAddress = ($_.MacAddress -replace '-',':'); LinkSpeed = $_.LinkSpeed; VlanID = $_.VlanID
                Virtual = [bool]$_.Virtual
                IPv4 = (($ip | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', ')
                Gateway = (($gw | Select-Object -ExpandProperty NextHop -Unique) -join ', ')
                DnsServers = (@($dns.ServerAddresses) -join ', ')
                Dhcp = [string]$dhcp
                DriverVersion = $_.DriverVersion; DriverDate = $_.DriverDate })
        })
    }

    $hotfix = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending |
                Select-Object -First 20 HotFixID, Description, InstalledOn)

    $svc = @(Get-CimCompat -ClassName Win32_Service)
    $rx  = ($AgentPatterns | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $agents = @($svc | Where-Object { $_.DisplayName -match $rx -or $_.Name -match $rx } |
                Select-Object Name, DisplayName, State, StartMode, StartName)
    $defender = $null
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        $defender = Get-MpComputerStatus -ErrorAction SilentlyContinue |
            Select-Object AMRunningMode, AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
    }

    $vss = @()
    try {
        $cur = $null
        foreach ($l in (& vssadmin.exe list writers 2>$null)) {
            if ($l -match "Writer name:\s*'(.+)'") { if ($cur) { $vss += $cur }; $cur = [ordered]@{ Writer = $Matches[1]; State = $null; LastError = $null } }
            elseif ($cur -and $l -match 'State:\s*\[\d+\]\s*(.+)$') { $cur.State = $Matches[1].Trim() }
            elseif ($cur -and $l -match 'Last error:\s*(.+)$') { $cur.LastError = $Matches[1].Trim() }
        }
        if ($cur) { $vss += $cur }
        $vss = @($vss | ForEach-Object { New-Object PSObject -Property $_ })
    } catch { }

    $bmc = $null
    if (-not $isVm) { $bmc = Get-BmcLanConfig }

    $lic = Get-CimCompat -ClassName SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" |
           Where-Object { $_.Name -like 'Windows*' } | Select-Object -First 1
    $licStatus = $null
    if ($lic) { $licStatus = switch ($lic.LicenseStatus) { 0 {'Unlicensed'} 1 {'Licensed'} 2 {'OOB grace'} 3 {'OOT grace'} 4 {'Non-genuine grace'} 5 {'Notification'} 6 {'Extended grace'} default {"Other ($($lic.LicenseStatus))"} } }

    New-Object PSObject -Property ([ordered]@{
        ComputerName      = $env:COMPUTERNAME
        Domain            = $cs.Domain
        PartOfDomain      = [bool]$cs.PartOfDomain
        DomainRole        = $cs.DomainRole
        Manufacturer      = $cs.Manufacturer
        Model             = $cs.Model
        SystemSKU         = $cs.SystemSKUNumber
        SerialNumber      = ([string]$bios.SerialNumber).Trim()
        AssetTag          = ([string]$enc.SMBIOSAssetTag).Trim()
        UUID              = $csp.UUID
        Platform          = $platform
        IsVirtual         = $isVm
        BIOSVersion       = $bios.SMBIOSBIOSVersion
        BIOSDate          = $bios.ReleaseDate
        OS                = $os.Caption
        OSRelease         = $os.Release
        OSBuild           = ('{0}.{1}' -f $os.Build, $os.UBR)
        DisplayVersion    = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).DisplayVersion
        EditionID         = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).EditionID
        LicenseStatus     = $licStatus
        LicenseChannel    = $lic.ProductKeyChannel
        PartialProductKey = $lic.PartialProductKey
        Sockets           = $cpus.Count
        CPUModel          = (($cpus | Select-Object -ExpandProperty Name -Unique) -join '; ').Trim()
        PhysicalCores     = $physCores
        LogicalProcessors = $cs.NumberOfLogicalProcessors
        MemoryGB          = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        MemoryModules     = @($dimm | ForEach-Object { New-Object PSObject -Property ([ordered]@{
                                Slot = $_.DeviceLocator; CapacityGB = [math]::Round($_.Capacity / 1GB); SpeedMHz = $_.Speed
                                Manufacturer = $_.Manufacturer; PartNumber = ([string]$_.PartNumber).Trim() }) })
        PhysicalDisks     = $disks
        NetworkAdapters   = $nics
        BMC               = $bmc
        TimeZone          = Get-TimeZoneCompat
        PendingReboot     = (Get-PendingReboot)
        LastHotfixes      = $hotfix
        Agents            = $agents
        Defender          = $defender
        VssWriters        = $vss
        InstallDate       = (Get-CimCompat -ClassName Win32_OperatingSystem).InstallDate
        LastBoot          = (Get-CimCompat -ClassName Win32_OperatingSystem).LastBootUpTime
    })
}

#endregion

#region ------------------------------------------------------------ Reports, bundle, sanitize

function ConvertTo-MdCell {
    param($Value, [int]$Max = 0)
    if ($null -eq $Value) { return '' }
    $v = [string]$Value
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) { $v = (@($Value) -join ', ') }
    $v = $v -replace '\|','/' -replace '\r?\n',' '
    if ($Max -gt 0 -and $v.Length -gt $Max) { $v = $v.Substring(0, $Max - 3) + '...' }
    $v
}

function Write-KitLedgerMd {
    param([string]$Path, [string]$Title)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# Collection ledger - $Title")
    [void]$md.AppendLine('')
    [void]$md.AppendLine("Toolkit v$script:KitVersion. Read this first. Failed, Partial or Skipped means a gap in the collection, not an absence in the environment.")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('| Collector | Status | Seconds | Detail |')
    [void]$md.AppendLine('|---|---|---|---|')
    foreach ($l in $script:Run.Ledger) {
        [void]$md.AppendLine(('| {0} | {1} | {2} | {3} |' -f $l.Collector, $l.Status, $l.Seconds, (ConvertTo-MdCell $l.Detail 300)))
    }
    Write-KitText -Path $Path -Text $md.ToString()
}

function Write-KitReferencesMd {
    param([string]$Path)
    $id = $script:Run.Identity
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# Environment references to $($id.NetBIOS)")
    [void]$md.AppendLine('')
    [void]$md.AppendLine('Every place in the environment that points at this server. Each row either breaks at')
    [void]$md.AppendLine('cutover or is covered by carrying the name, alias and IP forward.')
    [void]$md.AppendLine('')
    [void]$md.AppendLine('Identity tokens matched: ' + (($id.AllTokens) -join ', '))
    [void]$md.AppendLine('')
    foreach ($sev in 'Blocker','High','Medium','Low','Info') {
        $rows = @($script:Run.References | Where-Object { $_.Severity -eq $sev })
        if ($rows.Count -eq 0) { continue }
        [void]$md.AppendLine("## $sev ($($rows.Count))")
        [void]$md.AppendLine('')
        [void]$md.AppendLine('| Type | Location | Value | Matched | Remediation |')
        [void]$md.AppendLine('|---|---|---|---|---|')
        foreach ($r in $rows) {
            [void]$md.AppendLine(('| {0} | {1} | {2} | {3} | {4} |' -f (ConvertTo-MdCell $r.SourceType), (ConvertTo-MdCell $r.Location 120),
                (ConvertTo-MdCell $r.Value 160), (ConvertTo-MdCell $r.MatchedOn), (ConvertTo-MdCell $r.Remediation)))
        }
        [void]$md.AppendLine('')
    }
    if ($script:Run.References.Count -eq 0) { [void]$md.AppendLine('_No references recorded._') }
    Write-KitText -Path $Path -Text $md.ToString()
}

function New-KitClaudeBundle {
    <#
      CLAUDE-BUNDLE\ = the files to drag into a Claude project: a README that tells Claude how
      to read the export, the Markdown reports, the combined JSON when it is small enough, and
      the per-section JSON otherwise. Each file is kept under the upload size limit.
    #>
    param([string]$Purpose = 'Server migration discovery', [int]$MaxFileMB = 25)
    $b = Join-Path $script:Run.OutDir 'CLAUDE-BUNDLE'
    New-Item -ItemType Directory -Path $b -Force | Out-Null
    $copied = New-Object System.Collections.ArrayList
    foreach ($f in (Get-ChildItem -LiteralPath $script:Run.OutDir -File | Where-Object { $_.Extension -in '.md','.json' })) {
        if ($f.Length -le ($MaxFileMB * 1MB)) { Copy-Item -LiteralPath $f.FullName -Destination $b; [void]$copied.Add($f.Name) }
    }
    $combined = @(Get-ChildItem -LiteralPath $script:Run.OutDir -File -Filter '*.json' | Where-Object { $_.Length -gt ($MaxFileMB * 1MB) })
    if ($combined.Count -gt 0) {
        $sd = Join-Path $b 'sections'
        New-Item -ItemType Directory -Path $sd -Force | Out-Null
        foreach ($s in (Get-ChildItem -LiteralPath $script:Run.SectionDir -File)) {
            if ($s.Length -le ($MaxFileMB * 1MB)) { Copy-Item -LiteralPath $s.FullName -Destination $sd; [void]$copied.Add("sections\$($s.Name)") }
        }
    }
    $readme = @(
        "# README for Claude - $($script:Run.Identity.NetBIOS) ($($script:Run.Kind))",
        '',
        "Produced by the Migration toolkit v$script:KitVersion on $(Get-Date -Format 'yyyy-MM-dd HH:mm'). Purpose: $Purpose.",
        '',
        '## How to read this export',
        '1. LEDGER.md first. Failed / Partial / Skipped collectors are gaps in the data, not absences in the environment.',
        '2. REFERENCES.md: everything in the environment that points at this server, by severity.',
        '3. SUMMARY.md: platform, AD, roles, shares, hosted applications.',
        '4. The JSON (combined file, or sections\NN-Key.json) holds the full structured data; keys match the ledger.',
        '',
        '## Rules for the assistant',
        '- Separate what is in the data (cite file and key) from what is inferred.',
        '- Never claim a step succeeded; end every procedure with a verification command.',
        '- Every destructive step gets a rollback note.',
        '- Generated scripts must run on PowerShell 4.0 (Server 2012 R2) unless told otherwise.',
        '- To generate import scripts, give the New-MigrationArtifacts.ps1 command line rather than hand-writing them.',
        '',
        '## Files in this bundle'
    ) + @($copied | ForEach-Object { "- $_" })
    Write-KitText -Path (Join-Path $b 'README-FOR-CLAUDE.md') -Text ($readme -join "`r`n")
    $b
}

function New-KitSanitizedCopy {
    <#
      Writes <OutDir>-Sanitized\: text files with host names, FQDNs, domain names, IPv4
      addresses, serials and any extra terms replaced by stable tokens (SERVER-01, DOMAIN-01,
      10.255.x.y ...). Best effort for sharing outside the client; review before sending.
    #>
    param([string[]]$ExtraTerms = @())
    $src = $script:Run.OutDir
    $dst = "$src-Sanitized"
    New-Item -ItemType Directory -Path $dst -Force | Out-Null
    $map = [ordered]@{}
    $id  = $script:Run.Identity
    $i = 1
    foreach ($t in @($id.FQDN, $id.NetBIOS) + @($id.Aliases)) { if ($t -and -not $map.Contains($t)) { $map[$t] = ('SERVER-{0:D2}' -f $i); $i++ } }
    $j = 1
    foreach ($t in @($id.Domain) + @($env:USERDNSDOMAIN, $env:USERDOMAIN)) { if ($t -and -not $map.Contains($t)) { $map[$t] = ('DOMAIN-{0:D2}' -f $j); $j++ } }
    $k = 1
    foreach ($t in $ExtraTerms) { if ($t -and -not $map.Contains($t)) { $map[$t] = ('TERM-{0:D2}' -f $k); $k++ } }
    $serial = $null
    try { $serial = ([string](Get-CimCompat -ClassName Win32_BIOS).SerialNumber).Trim() } catch { }
    if ($serial -and $serial.Length -ge 5 -and -not $map.Contains($serial)) { $map[$serial] = 'SERIAL-01' }

    $ipMap = @{}
    $ipRx  = New-Object System.Text.RegularExpressions.Regex '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
    $termKeys = @($map.Keys | Sort-Object Length -Descending)
    $termRx = $null
    if ($termKeys.Count -gt 0) {
        $termPattern = '(' + (($termKeys | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'
        $termRx = New-Object System.Text.RegularExpressions.Regex -ArgumentList $termPattern, ([System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }
    $textExt = '.md','.json','.csv','.txt','.log','.xml','.reg','.ps1','.cmd','.bat'
    foreach ($f in (Get-ChildItem -LiteralPath $src -Recurse -File)) {
        $rel  = $f.FullName.Substring($src.Length).TrimStart('\')
        $out  = Join-Path $dst $rel
        New-Item -ItemType Directory -Path (Split-Path $out) -Force | Out-Null
        if ($textExt -notcontains $f.Extension.ToLower()) { continue }   # binary exports are not copied
        $text = $null
        try { $text = [IO.File]::ReadAllText($f.FullName) } catch { continue }   # e.g. a locked transcript
        if ($termRx) {
            $text = $termRx.Replace($text, [System.Text.RegularExpressions.MatchEvaluator]{
                param($m)
                foreach ($key in $map.Keys) { if ([string]::Equals($key, $m.Value, [StringComparison]::OrdinalIgnoreCase)) { return $map[$key] } }
                $m.Value })
        }
        $text = $ipRx.Replace($text, [System.Text.RegularExpressions.MatchEvaluator]{
            param($m)
            $v = $m.Value
            if ($v -match '^(0\.0\.0\.0|127\.0\.0\.1|255\.255\.255\.\d+|\d+\.\d+\.\d+\.0)$') { return $v }
            if (-not $ipMap.ContainsKey($v)) { $n = $ipMap.Count + 1; $ipMap[$v] = ('10.255.{0}.{1}' -f [math]::Floor($n / 250), (($n % 250) + 1)) }
            $ipMap[$v] })
        Write-KitText -Path $out -Text $text
    }
    $note = @('# Sanitized copy', '', 'Tokens replaced (mapping kept OUT of this folder):', '') +
            @($map.Values | ForEach-Object { "- $_" }) + @("- $($ipMap.Count) IPv4 addresses -> 10.255.x.y", '',
            'Binary exports (printbrm, DHCP XML is kept as text, CliXml) are not copied. Review before sharing: user names,',
            'share names and free-text descriptions are NOT replaced.')
    Write-KitText -Path (Join-Path $dst 'SANITIZED.md') -Text ($note -join "`r`n")
    $legend = @('Original,Token') + @($map.Keys | ForEach-Object { '"{0}","{1}"' -f $_, $map[$_] }) + @($ipMap.Keys | ForEach-Object { '"{0}","{1}"' -f $_, $ipMap[$_] })
    Write-KitText -Path (Join-Path $src 'sanitize-legend.csv') -Text ($legend -join "`r`n")
    $dst
}

#endregion

Export-ModuleMember -Function * -Variable KitVersion
