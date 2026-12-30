# Local read-only collector. No network upload or remote command channel.
param([string]$OutputPath = ".\sambaadm-windows.json")
$ErrorActionPreference = 'Stop'
$pc = Get-CimInstance Win32_ComputerSystem
if (-not $pc.PartOfDomain) { throw 'Expected a domain workstation' }
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
             'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
[ordered]@{
    Node = "$($pc.DNSHostName).$($pc.Domain)".ToLowerInvariant()
    At = [DateTime]::UtcNow.ToString('o')
    OS = (Get-CimInstance Win32_OperatingSystem).Caption
    Vendor = $pc.Manufacturer
    Model = $pc.Model
    Serial = (Get-CimInstance Win32_BIOS).SerialNumber
    CPU = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
    RAM = $pc.TotalPhysicalMemory
    Disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { "$($_.DeviceID) $($_.FreeSpace)/$($_.Size)" })
    Network = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { "$($_.Description) $($_.IPAddress -join ',')" })
    Packages = @(Get-ItemProperty $uninstall -ErrorAction SilentlyContinue | Where-Object DisplayName | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" } | Sort-Object -Unique)
} | ConvertTo-Json | Set-Content -LiteralPath $OutputPath -Encoding UTF8
