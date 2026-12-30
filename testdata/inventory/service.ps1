$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Requires disposable hosted runner' }
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'sambaadm-inventory'
$name = 'SambaadmInventory'
if ((Test-Path -LiteralPath $dir) -or (Get-Service $name -ErrorAction SilentlyContinue)) { throw 'Existing inventory service' }
$test = Join-Path $env:RUNNER_TEMP 'windows-inventory.ps1'
@'
param([switch]$Send,[switch]$Machine)
if (-not ($Send -and $Machine)) { exit 2 }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-19') { exit 3 }
exit 0
'@ | Set-Content -LiteralPath $test -Encoding ASCII
$install = Join-Path $env:RUNNER_TEMP 'install-service.ps1'
Copy-Item -LiteralPath "$PSScriptRoot\..\..\deploy\inventory\install-service.ps1" -Destination $install
$binary = (Get-FileHash "$env:RUNNER_TEMP\sambaadm-inventory.exe").Hash
$scriptHash = (Get-FileHash $test).Hash
try {
    & $install -ServiceHash $binary -CollectorHash $scriptHash
    for ($i=0; $i -lt 30; $i++) {
        $entry = Get-EventLog -LogName Application -Source $name -Newest 1 -ErrorAction SilentlyContinue
        if ($entry) { break }
        Start-Sleep -Seconds 1
    }
    if ($entry.EventID -ne 1) { throw 'Collector did not run as LOCAL SERVICE' }
    & $install -ServiceHash $binary -CollectorHash $scriptHash
    if ((Get-Service $name).Status -ne 'Running') { throw 'Repeat installation failed' }
} finally {
    if (Get-Service $name -ErrorAction SilentlyContinue) {
        Stop-Service $name
        & "$env:SystemRoot\System32\sc.exe" delete $name
    }
    if ([Diagnostics.EventLog]::SourceExists($name)) { Remove-EventLog -Source $name }
}
