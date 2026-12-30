# Computer startup script. Pin both SHA-256 values in an administrator-controlled GPO.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ServiceHash,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CollectorHash
)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sambaadm-inventory'
if (-not (Test-Path -LiteralPath $root)) { $null = New-Item -ItemType Directory -Path $root }
if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected inventory path' }
$name = 'SambaadmInventory'
$binary = Join-Path $root 'sambaadm-inventory.exe'
$expected = @{ 'sambaadm-inventory.exe'=$ServiceHash; 'windows-inventory.ps1'=$CollectorHash }
$stage = Join-Path $root ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $stage
try {
    $changed = $false
    foreach ($file in $expected.Keys) {
        $src = Join-Path $stage $file
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $src
        if ((Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash -ne $expected[$file]) { throw "Invalid digest for $file" }
        $dest = Join-Path $root $file
        if (-not (Test-Path -LiteralPath $dest) -or (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $expected[$file]) { $changed = $true }
    }
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service) {
        $config = Get-CimInstance Win32_Service -Filter "Name='SambaadmInventory'"
        if ($config.PathName.Trim('"') -ne $binary -or $config.StartName -ne 'NT AUTHORITY\LocalService') { throw 'Unexpected service configuration' }
    }
    if ($changed) {
        if ($service) { Stop-Service -Name $name }
        foreach ($file in $expected.Keys) { Move-Item -LiteralPath (Join-Path $stage $file) -Destination (Join-Path $root $file) -Force }
    }
    if (-not $service) {
        $argsService = @{Name=$name;DisplayName='sambaadm Inventory';StartName='NT AUTHORITY\LocalService';PathName=('"'+$binary+'"');StartMode='Automatic';ServiceType=[uint32]16;ErrorControl=[uint32]1}
        $created = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments $argsService
        if ($created.ReturnValue -ne 0) { throw "Service creation failed ($($created.ReturnValue))" }
    }
    if (-not [Diagnostics.EventLog]::SourceExists($name)) { New-EventLog -LogName Application -Source $name }
    Start-Service -Name $name
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force
}
