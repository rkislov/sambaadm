# Exercise the release script on Windows PowerShell, without joining a domain,
# creating any scheduled tasks or contacting a panel.
$ErrorActionPreference = 'Stop'
Import-Module ScheduledTasks
$collector = Join-Path $PSScriptRoot '..\..\deploy\inventory\windows-inventory.ps1'
$env:LOCALAPPDATA = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $env:LOCALAPPDATA
$path = Join-Path $env:LOCALAPPDATA 'report.json'
function Get-CimInstance {
    param($ClassName,$Namespace,$Filter,$ErrorAction)
    switch ($ClassName) {
        'Win32_ComputerSystem' { [pscustomobject]@{ DNSHostName='PC01'; Domain='LAB.EXAMPLE'; PartOfDomain=$true; TotalPhysicalMemory=8GB } }
        'Win32_OperatingSystem' { [pscustomobject]@{ Caption='Windows 11' } }
        'RSOP_RegistryPolicySetting' {
            [pscustomobject]@{ registryKey='Software\Policies\Lab'; valueName='Enable'; GPOID='Baseline'; precedence=1 }
            [pscustomobject]@{ registryKey='Software\Policies\Lab'; valueName='Enable'; GPOID='Legacy'; precedence=2 }
        }
        'RSOP_GPO' {
            if ($global:smokeunavailable) { throw 'no access' }
            foreach ($state in 'applied','denied','disabled','filtered') {
                [pscustomobject]@{ id=$state; name=$state; version=3; enabled=$state -ne 'disabled'; filterAllowed=$state -ne 'filtered'; accessDenied=$state -eq 'denied' }
            }
        }
    }
}
function Get-ItemProperty { param($Path,$ErrorAction) [pscustomobject]@{ DisplayName='Test App'; DisplayVersion='1.0' } }
function Read-Host { param($Prompt,[switch]$AsSecureString) ConvertTo-SecureString ('a'*64) -AsPlainText -Force }
function Invoke-WebRequest {
    param([switch]$UseBasicParsing,$Uri,$Method,$Headers,$Body,$ContentType,$MaximumRedirection,$TimeoutSec)
    if ($Uri -cne 'https://panel.example/inventory/windows/pc01.lab.example' -or
        $Headers.Authorization -cne ('Bearer '+('a'*64)) -or $Method -ne 'Post' -or $MaximumRedirection -ne 0) { throw 'Unexpected request' }
    $report = [Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json
    if ($report.Node -cne 'pc01.lab.example' -or $report.Policies.Count -ne 4) { throw 'Invalid payload' }
    $global:smokecount++
}
function Register-ScheduledTask {
    param($TaskName,$Action,$Trigger,$Principal,$Settings,[switch]$Force)
    if ($Action.Arguments -notlike '* -Send*' -or $Action.Arguments.Contains(('a'*64))) { throw 'Unsafe task' }
    $global:smokeregistered = $true
}
$global:smokecount=0
$global:smokeunavailable=$true
& $collector -OutputPath $path
$local = Get-Content $path -Raw | ConvertFrom-Json
if ($null -ne $local.Policies -or $local.Packages[0] -ne 'Test App 1.0') { throw 'Legacy file export failed' }
$global:smokeunavailable=$false
& $collector -OutputPath $path
$local = Get-Content $path -Raw | ConvertFrom-Json
if (($local.Policies.Status -join ',') -ne 'applied,denied,disabled,filtered') { throw 'Policy classification failed' }
if ($local.UserPolicies.Count -ne 4 -or $local.Settings.Count -ne 4 -or $local.Settings[1].Priority -ne 2) { throw 'User policies or precedence missing' }
& $collector -Register https://panel.example
if (-not $global:smokeregistered) { throw 'Task missing' }
& $collector -Send
if ($global:smokecount -ne 2) { throw 'Expected initial upload and scheduled upload' }

# Use the actual protected installation directory on a disposable Windows runner.
# Never touch a pre-existing installation.
$folder = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sambaadm-inventory'
$null = New-Item -ItemType Directory -Path $folder -ErrorAction Stop
$machineScript = Join-Path $folder 'windows-inventory.ps1'
$keyPath = Join-Path $folder 'machine.key'
try {
    Copy-Item -LiteralPath $collector -Destination $folder
    $global:smokeregistered = $false
    & $machineScript -Register https://panel.example -Machine
    if (-not $global:smokeregistered) { throw 'Machine task missing' }
    & $machineScript -Send -Machine
    if ($global:smokecount -ne 4) { throw 'Machine registration failed' }
    if ((Get-Content -LiteralPath $keyPath -Raw).Contains(('a'*64))) { throw 'Unprotected credential' }
    if (-not (Get-Acl -LiteralPath $keyPath).AreAccessRulesProtected) { throw 'Key inherits directory permissions' }
} finally {
    foreach ($path in $keyPath,$machineScript) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if (-not (Get-ChildItem -LiteralPath $folder -Force)) { Remove-Item -LiteralPath $folder }
}
