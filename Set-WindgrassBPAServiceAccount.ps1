#requires -RunAsAdministrator
<#
Changes the account the WindgrassBPADiscovery service runs as, so read-only extended checks
(domain controller logs, dcdiag, GPO analysis) can use domain rights. Use -Reset to go back to NETWORK SERVICE.
The password is read from the WINDGRASSBPA_SERVICE_PASSWORD environment variable or prompted for.
#>
[CmdletBinding()]
param(
    [string]$ServiceAccount,
    [switch]$Reset,
    [string]$InstallPath = (Join-Path $env:ProgramFiles 'WindgrassBPA')
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'WorkerAccount.ps1')
$workerPath = Join-Path $InstallPath 'worker'
$service = Get-Service -Name WindgrassBPADiscovery
if ($Reset) {
    $ServiceAccount = $null
    $service.Stop(); $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $cim = Get-CimInstance Win32_Service -Filter "Name='WindgrassBPADiscovery'"
    Invoke-CimMethod -InputObject $cim -MethodName Change -Arguments @{ StartName = 'NT AUTHORITY\NetworkService'; StartPassword = '' } | Out-Null
}
else {
    if (-not $ServiceAccount) { throw 'Specify -ServiceAccount DOMAIN\name or -Reset.' }
    $password = $env:WINDGRASSBPA_SERVICE_PASSWORD
    if (-not $password -and -not $ServiceAccount.EndsWith('$')) {
        $secure = Read-Host "Password for $ServiceAccount" -AsSecureString
        $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
    }
    if ($service.Status -ne 'Stopped') { $service.Stop(); $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }
    Set-WorkerServiceAccount $ServiceAccount $password $workerPath
}
Start-Service WindgrassBPADiscovery
Write-Host 'The discovery service was restarted. The next scan records its identity on the Settings > Scan Scope tab.'
