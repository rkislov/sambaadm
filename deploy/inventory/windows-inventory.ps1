# Local report by default. Scheduled delivery uses Windows DPAPI in user or machine scope.
[CmdletBinding(DefaultParameterSetName='File')]
param(
    [Parameter(ParameterSetName='File')][string]$OutputPath = ".\sambaadm-windows.json",
    [Parameter(ParameterSetName='Enroll', Mandatory)][uri]$Register,
    [Parameter(ParameterSetName='Agent', Mandatory)][switch]$Send,
    [Parameter(ParameterSetName='Agent')][Parameter(ParameterSetName='Enroll')][switch]$Machine
)
$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -ne 'File') {
    $secretFile = Join-Path $env:LOCALAPPDATA 'sambaadm\inventory.key'
}
if ($Machine) {
    Add-Type -AssemblyName System.Security
    $folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sambaadm-inventory'
    $secretFile = Join-Path $folder 'machine.key'
    if ($Register) {
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Machine registration requires elevated Windows PowerShell'
        }
        if ($PSScriptRoot -ne $folder) { throw 'Install the collector in Program Files\sambaadm-inventory' }
        $directory = Get-Item -LiteralPath $folder -Force
        if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Expected a local installation directory' }
    }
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
function Read-Policies($Namespace) {
    Get-CimInstance -Namespace $Namespace -ClassName RSOP_GPO -ErrorAction Stop | ForEach-Object {
        $state = if ($_.accessDenied) { 'denied' }
                 elseif ($_.enabled -eq $false) { 'disabled' }
                 elseif ($_.filterAllowed -eq $false) { 'filtered' }
                 elseif ($_.enabled -and $_.filterAllowed -and $_.accessDenied -eq $false) { 'applied' }
                 else { 'unknown' }
        $title = if ($_.name) { $_.name } else { $_.id }
        [ordered]@{ Name = $title; ID = $_.id; Status = $state; Version = [uint32]$_.version }
    }
}
function Read-Precedence($Namespace, $Scope) {
    Get-CimInstance -Namespace $Namespace -ClassName RSOP_RegistryPolicySetting -ErrorAction Stop |
        Where-Object { $_.registryKey -and $_.GPOID -and $_.precedence -gt 0 } |
        Select-Object -First 1024 | ForEach-Object {
            [ordered]@{ Scope=$Scope; Key=$_.registryKey; Name=$_.valueName; GPO=$_.GPOID; Priority=[int]$_.precedence }
        }
}
$machineSpace = 'root\RSOP\Computer'
try { $policies = @(Read-Policies $machineSpace) } catch { $policies = $null }
try { $settings = @(Read-Precedence $machineSpace 'computer') } catch { $settings = @() }
$interactive = $null
$userPolicies = $null
if (-not $Machine) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $userSpace = 'root\RSOP\User\' + $identity.User.Value.Replace('-','_')
    try {
        $userPolicies = @(Read-Policies $userSpace)
        $interactive = $identity.Name
        $settings += @(Read-Precedence $userSpace 'user')
    } catch { Write-Verbose 'User RSoP incomplete' }
}
$pending = $null
try {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $searcher.Online = $false
    $result = $searcher.Search('IsInstalled=0 and IsHidden=0')
    if ($result.ResultCode -eq 2) { $pending = $result.Updates.Count }
} catch { Write-Verbose 'Windows Update cache unavailable' }
$admins = $null
try {
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object -First 256 -ExpandProperty Name)
} catch { Write-Verbose 'Local administrators unavailable' }
$certificates = $null
try {
    $certificates = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop | Sort-Object NotAfter | Select-Object -First 128 | ForEach-Object {
        [ordered]@{Subject=$_.Subject; Issuer=$_.Issuer; Until=$_.NotAfter.ToUniversalTime().ToString('o')}
    })
} catch { Write-Verbose 'Machine certificates unavailable' }
$report = [ordered]@{
    Machine = [bool]$Machine
    Admins = $admins
    Certificates = $certificates
    Policies = $policies
    Settings = $settings
    UserPolicies = $userPolicies
    User = $interactive
    PendingUpdates = $pending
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
if ($Machine -and $Send) {
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($protected),$null,'LocalMachine')
    $plain = [Text.Encoding]::UTF8.GetString($bytes)
} else {
$secret = ConvertTo-SecureString -String $protected.Trim()
$plain = [PSCredential]::new('inventory', $secret).GetNetworkCredential().Password
}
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
    $arguments = '-NoProfile -NonInteractive -File "' + $PSCommandPath + '" -Send'
    if ($Machine) {
        $account = [Security.Principal.SecurityIdentifier]::new('S-1-5-19')
        $principal = New-ScheduledTaskPrincipal -UserId ($account.Translate([Security.Principal.NTAccount]).Value) -LogonType ServiceAccount
        $arguments += ' -Machine'
        $taskName = 'sambaadm Inventory Machine'
        $acl = New-Object Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true,$false)
        foreach ($sid in 'S-1-5-32-544','S-1-5-18','S-1-5-19') {
            $rights = if ($sid -eq 'S-1-5-19') { 'Read' } else { 'FullControl' }
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),$rights,'Allow'))
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes("$origin $plain")
        $cipher = [Security.Cryptography.ProtectedData]::Protect($bytes,$null,'LocalMachine')
        $tmp = Join-Path $folder ([guid]::NewGuid().ToString())
        $stream = [IO.File]::Create($tmp,4096,[IO.FileOptions]::None,$acl)
        $stream.Dispose()
        [IO.File]::WriteAllText($tmp,[Convert]::ToBase64String($cipher))
        Move-Item -LiteralPath $tmp -Destination $secretFile -Force
    } else {
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $secretFile)
    # Bind origin and token together inside the protected value.
    ConvertTo-SecureString "$origin $plain" -AsPlainText -Force | ConvertFrom-SecureString |
        Set-Content -LiteralPath $secretFile -Encoding ASCII
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $user = $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $taskName = 'sambaadm Inventory ' + $identity.User.Value
    }
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Daily -At '12:00'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings -Force
}
