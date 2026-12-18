# Collects raw facts on Windows for endpoint-health and prints them as JSON.
# It only reads settings; it never changes anything. Each block runs on its
# own, so one that needs administrator rights can fail without stopping the
# rest. The Python side turns this output into the common facts format.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$out = [ordered]@{ errors = @() }

function Add-Fact([string]$Name, [scriptblock]$Block) {
    try {
        $out[$Name] = & $Block
    } catch {
        $out.errors += [ordered]@{ collector = $Name; message = $_.Exception.Message }
    }
}

function Iso($Date) {
    if ($null -eq $Date) { return $null }
    return ([datetime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

Add-Fact 'os' {
    $os = Get-CimInstance Win32_OperatingSystem
    [ordered]@{
        hostname  = $env:COMPUTERNAME
        caption   = $os.Caption
        version   = $os.Version
        build     = $os.BuildNumber
        last_boot = Iso $os.LastBootUpTime
        now       = Iso (Get-Date)
        total_kb  = [int64]$os.TotalVisibleMemorySize
        free_kb   = [int64]$os.FreePhysicalMemory
        is_admin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                        [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
}

# FreePhysicalMemory leaves out the standby cache, which Windows hands back
# the moment a program needs it. "Available Bytes" counts it, like Task Manager.
Add-Fact 'memory' {
    [ordered]@{ available = [int64](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes }
}

Add-Fact 'cpu' {
    $load = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    [ordered]@{ count = [int]$env:NUMBER_OF_PROCESSORS; load_percent = $load }
}

Add-Fact 'disks' {
    , @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{ id = $_.DeviceID; fs = $_.FileSystem; size = [int64]$_.Size; free = [int64]$_.FreeSpace }
    })
}

Add-Fact 'defender' {
    $m = Get-MpComputerStatus
    [ordered]@{
        antivirus_enabled  = $m.AntivirusEnabled
        realtime           = $m.RealTimeProtectionEnabled
        signature_age_days = $m.AntivirusSignatureAge
        signature_updated  = Iso $m.AntivirusSignatureLastUpdated
    }
}

# Security Center lists every registered antivirus product. It exists on
# Windows 10 and 11 but not on Windows Server.
Add-Fact 'security_center' {
    , @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct | ForEach-Object {
        [ordered]@{ name = $_.displayName; state = [int64]$_.productState }
    })
}

Add-Fact 'firewall' {
    , @(Get-NetFirewallProfile | ForEach-Object {
        [ordered]@{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') }
    })
}

Add-Fact 'hotfix' {
    $h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($h) { [ordered]@{ id = $h.HotFixID; installed = Iso $h.InstalledOn } } else { $null }
}

Add-Fact 'reboot' {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    [ordered]@{ pending = [bool](@($keys | Where-Object { Test-Path $_ }).Count) }
}

Add-Fact 'windows_update' {
    $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $noAuto = $null
    if (Test-Path $policy) { $noAuto = (Get-ItemProperty $policy -ErrorAction SilentlyContinue).NoAutoUpdate }
    [ordered]@{
        no_auto_update = $noAuto
        service_start  = [string](Get-Service wuauserv).StartType
    }
}

Add-Fact 'bitlocker' {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
    [ordered]@{ protection = [string]$v.ProtectionStatus; status = [string]$v.VolumeStatus }
}

Add-Fact 'rdp' {
    $ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    $tcp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    [ordered]@{ deny = $ts.fDenyTSConnections; nla = $tcp.UserAuthentication }
}

Add-Fact 'smb1' {
    [ordered]@{ enabled = (Get-SmbServerConfiguration).EnableSMB1Protocol }
}

# The Administrators group is found by its SID so this works on Windows
# installed in any language.
Add-Fact 'admins' {
    try {
        , @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { [string]$_.Name })
    } catch {
        $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $group = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        , @(([ADSI]"WinNT://./$group,group").Invoke('Members') | ForEach-Object {
            $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null)
        })
    }
}

Add-Fact 'guest' {
    $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
    if ($g) { [ordered]@{ name = $g.Name; enabled = $g.Enabled } } else { $null }
}

Add-Fact 'time' {
    # w32tm may write to stderr; don't let that count as a failure.
    $ErrorActionPreference = 'Continue'
    $text = (& w32tm /query /status 2>&1 | Out-String)
    [ordered]@{ text = $text; exit = $LASTEXITCODE }
}

$out | ConvertTo-Json -Depth 6 -Compress
