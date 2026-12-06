#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallPath
)

$ErrorActionPreference = 'Stop'
$InstallPath = [IO.Path]::GetFullPath($InstallPath).TrimEnd('\')
$worker = Join-Path $InstallPath 'worker\WindgrassBPA.Worker.exe'
$monitor = Join-Path $InstallPath 'monitor'
$executable = Join-Path $monitor 'WindgrassBPA-Monitor.exe'
$source = Join-Path $PSScriptRoot 'monitor'
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'

$service = Get-CimInstance Win32_Service -Filter "Name='WindgrassBPADiscovery'"
if (-not $service) { throw 'The WindgrassBPA discovery service does not exist.' }
$servicePath = [regex]::Match($service.PathName, '^\s*"?(.+?\.exe)"?(?:\s|$)',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Groups[1].Value
if (-not $servicePath -or -not [IO.Path]::GetFullPath($servicePath).Equals($worker, [StringComparison]::OrdinalIgnoreCase) -or
    -not (Test-Path -LiteralPath (Join-Path $InstallPath 'WindgrassBPA.Web.dll') -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path $InstallPath 'web.config') -PathType Leaf)) {
    throw 'The service and application files do not match the specified installation directory.'
}
if (-not (Test-Path -LiteralPath (Join-Path $source 'WindgrassBPA-Monitor.exe') -PathType Leaf)) {
    throw 'The extracted installer bundle does not contain the service monitor.'
}
if (Test-Path -LiteralPath $monitor) { throw "The directory '$monitor' already exists; it will not be overwritten." }
if ($null -ne (Get-ItemProperty -LiteralPath $runKey -Name 'WindgrassBPAServiceMonitor' -ErrorAction SilentlyContinue)) {
    throw 'The WindgrassBPA monitor startup entry already exists; it will not be overwritten.'
}

New-Item -ItemType Directory -Path $monitor | Out-Null
Copy-Item -Path (Join-Path $source '*') -Destination $monitor -Recurse
$description = 'Collects read-only Active Directory inventory and generates configured local AI insights.'
$result = & sc.exe description WindgrassBPADiscovery $description 2>&1
if ($LASTEXITCODE -ne 0) { throw "Could not set the service description: $($result -join ' ')" }
New-ItemProperty -LiteralPath $runKey -Name 'WindgrassBPAServiceMonitor' `
    -Value ('"' + $executable + '"') -PropertyType String | Out-Null
Write-Host "Service description and monitor installed. The monitor starts at the next sign-in; to start it now, run '$executable' without elevation."
