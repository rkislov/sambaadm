# Local report by default. Scheduled delivery uses a per-user Windows DPAPI secret.
[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(ParameterSetName='File')][string]$OutputPath = ".\sambaadm-windows.json",
    [Parameter(ParameterSetName='Enroll', Mandatory)][uri]$Register,
    [Parameter(ParameterSetName='Agent', Mandatory)][switch]$Send
)
$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -ne 'File') {
    $secretFile = Join-Path $env:LOCALAPPDATA 'sambaadm\inventory.key'
}
if ($Register) {
    if (-not $Register.IsAbsoluteUri -or $Register.Scheme -ne 'https' -or $Register.UserInfo -or
        $Register.AbsolutePath -ne '/' -or $Register.Query -or $Register.Fragment) { throw 'Expected an HTTPS origin' }
    $token = Read-Host 'Station token' -AsSecureString
    if ($token.Length -ne 64) { throw 'Invalid token length' }
    $protected = ConvertFrom-SecureString -SecureString $token
    $token.Dispose()
    # Test the credential before changing the local schedule.
    $origin = $Register.GetLeftPart([UriPartial]::Authority)
}
if ($Send) {
    $protected = Get-Content -LiteralPath $secretFile -Raw
}
$pc = Get-CimInstance Win32_ComputerSystem
if (-not $pc.PartOfDomain) { throw 'Expected a domain workstation' }
$uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
             'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$policies = $null
try {
    $policies = @(Get-CimInstance -Namespace 'root\RSOP\Computer' -ClassName RSOP_GPO -ErrorAction Stop | ForEach-Object {
        $state = if ($_.accessDenied) { 'denied' }
                 elseif ($_.enabled -eq $false) { 'disabled' }
                 elseif ($_.filterAllowed -eq $false) { 'filtered' }
                 elseif ($_.enabled -and $_.filterAllowed -and $_.accessDenied -eq $false) { 'applied' }
                 else { 'unknown' }
        $title = if ($_.name) { $_.name } else { $_.id }
        [ordered]@{ Name = $title; ID = $_.id; Status = $state; Version = [uint32]$_.version }
    })
} catch { $policies = $null }
$report = [ordered]@{
    Policies = $policies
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
} | ConvertTo-Json -Depth 4 -Compress
if (-not $Send -and -not $Register) {
    $report | Set-Content -LiteralPath $OutputPath -Encoding UTF8
    return
}
$secret = ConvertTo-SecureString -String $protected.Trim()
$plain = [PSCredential]::new('inventory', $secret).GetNetworkCredential().Password
if ($Send) {
    $origin, $plain = $plain -split ' ', 2
}
if ($plain -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid station token' }
$node = "$($pc.DNSHostName).$($pc.Domain)".ToLowerInvariant()
$body = [Text.Encoding]::UTF8.GetBytes($report)
if ($body.Length -gt 1MB) { throw 'Report exceeds 1 MiB' }
$null = Invoke-WebRequest -UseBasicParsing -Uri "$origin/inventory/windows/$node" -Method Post `
    -Headers @{Authorization = "Bearer $plain"} -Body $body -ContentType 'application/json' `
    -MaximumRedirection 0 -TimeoutSec 60
if ($Register) {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $secretFile)
    # Bind origin and token together inside the protected value.
    ConvertTo-SecureString "$origin $plain" -AsPlainText -Force | ConvertFrom-SecureString |
        Set-Content -LiteralPath $secretFile -Encoding ASCII
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $user = $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument ('-NoProfile -NonInteractive -File "' + $PSCommandPath + '" -Send')
    $trigger = New-ScheduledTaskTrigger -Daily -At '12:00'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
    Register-ScheduledTask -TaskName ("sambaadm Inventory " + $identity.User.Value) -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings -Force
}
