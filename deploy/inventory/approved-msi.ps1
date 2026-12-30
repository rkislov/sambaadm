# Deploy as a computer startup policy. Use only a vetted MSI in a read-only distribution point.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Remove')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('^\{[a-fA-F0-9-]{36}\}$')][string]$Product,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_.-]+\.msi$')][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$Digest
)
$ErrorActionPreference = 'Stop'
$code = [guid]::ParseExact($Product,'B')
$installer = New-Object -ComObject WindowsInstaller.Installer
$installed = $installer.ProductState($Product) -eq 5
if ($installed -eq ($Action -eq 'Install')) { return }
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
try {
    $msi = Join-Path $dir $Package
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $Package) -Destination $msi
    if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $Digest -or
        (Get-AuthenticodeSignature -LiteralPath $msi).Status -ne 'Valid') { throw 'Package signature or digest mismatch' }
    $db = $installer.OpenDatabase($msi,0)
    $view = $db.OpenView("SELECT "+[char]96+"Value"+[char]96+" FROM "+[char]96+"Property"+[char]96+" WHERE "+[char]96+"Property"+[char]96+"='ProductCode'")
    $view.Execute()
    if ([guid]$view.Fetch().StringData(1) -ne $code) { throw 'Product code mismatch' }
    $view.Close()
    foreach ($com in $view,$db) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($com) }
    $parameters = if ($Action -eq 'Install') { '/i "'+$msi+'" /qn /norestart' } else { '/x '+$Product+' /qn /norestart' }
    $job=Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $parameters -PassThru -Wait
    if ($job.ExitCode -notin 0,3010) { throw "MSI error $($job.ExitCode)" }
} finally { Remove-Item -LiteralPath $dir -Recurse -Force }
