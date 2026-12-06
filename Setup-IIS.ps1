#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$SiteName = 'WindgrassBPA',
    [string]$HostName = 'localhost',
    [ValidateRange(1, 65535)]
    [int]$Port = 8080,
    [string]$SqlServer,
    [string]$SqlDatabase = 'WindgrassBPA',
    [switch]$LocalSql,
    [string]$SetupGroupSid,
    [string]$CertificateThumbprint,
    [switch]$AllowRemote,
    [string]$PublishPath = 'artifacts\publish',
    [string]$InstallPath = "$env:SystemDrive\inetpub\WindgrassBPA"
)

$ErrorActionPreference = 'Stop'
$solutionDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$PublishPath = if ([System.IO.Path]::IsPathRooted($PublishPath)) {
    [System.IO.Path]::GetFullPath($PublishPath)
}
else {
    [System.IO.Path]::GetFullPath((Join-Path $solutionDirectory $PublishPath))
}
$InstallPath = [System.IO.Path]::GetFullPath($InstallPath)

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session.'
}

if ((-not [string]::IsNullOrWhiteSpace($SqlServer) -and $SqlServer.Contains(';')) -or
    $SqlDatabase.Contains(';')) {
    throw 'The SQL Server instance and database name cannot contain semicolons.'
}
if ([Uri]::CheckHostName($HostName) -ne [UriHostNameType]::Dns) {
    throw 'HostName must be a DNS name.'
}
if ($AllowRemote -and [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
    throw 'Remote bindings require an HTTPS certificate.'
}
if ($LocalSql -and $SqlServer -ne 'lpc:.\WindgrassBPA') {
    throw 'LocalSql may only be used with the dedicated local WindgrassBPA SQL instance.'
}
if ($SetupGroupSid -and $SetupGroupSid -notmatch '^S-1-5-21-(\d+-){3}\d+$') {
    throw 'SetupGroupSid must be a local Windows group SID.'
}
if ($CertificateThumbprint) {
    $CertificateThumbprint = $CertificateThumbprint.Replace(' ', '').ToUpperInvariant()
    if ($CertificateThumbprint -notmatch '^[A-F0-9]{40}$') {
        throw 'CertificateThumbprint must be a SHA-1 certificate thumbprint.'
    }
    $certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$CertificateThumbprint" -ErrorAction Stop
    if (-not $certificate.HasPrivateKey -or $certificate.NotAfter -le (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) {
        throw 'The selected certificate must be valid and have a private key in LocalMachine\My.'
    }
}

if ($InstallPath.StartsWith($solutionDirectory, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The IIS deployment directory must be outside the source solution directory.'
}

Import-Module WebAdministration -ErrorAction Stop

if (Get-Website -Name $SiteName -ErrorAction SilentlyContinue) {
    throw "IIS site '$SiteName' already exists. No existing site was changed."
}

if (Test-Path -LiteralPath "IIS:\AppPools\$SiteName") {
    throw "IIS application pool '$SiteName' already exists. No existing pool was changed."
}

if (Test-Path -LiteralPath $InstallPath) {
    throw "Deployment directory '$InstallPath' already exists. No existing files were changed."
}

if (-not (Test-Path -LiteralPath $PublishPath -PathType Container)) {
    throw "Publish output '$PublishPath' was not found. Publish the web project before running this script."
}

$sourceWebConfigPath = Join-Path $PublishPath 'web.config'
$sourceWebAssemblyPath = Join-Path $PublishPath 'WindgrassBPA.Web.dll'
if (-not (Test-Path -LiteralPath $sourceWebConfigPath) -or
    -not (Test-Path -LiteralPath $sourceWebAssemblyPath)) {
    throw "Publish output '$PublishPath' is missing web.config or WindgrassBPA.Web.dll."
}

$aspNetCoreRuntimePath = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.AspNetCore.App'
$hasNet10Runtime = Test-Path -LiteralPath $aspNetCoreRuntimePath -PathType Container
if ($hasNet10Runtime) {
    $hasNet10Runtime = [bool](Get-ChildItem -LiteralPath $aspNetCoreRuntimePath -Directory |
        Where-Object { $_.Name -match '^10\.' } |
        Select-Object -First 1)
}

$aspNetCoreModulePath = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
if (-not $hasNet10Runtime -or -not (Test-Path -LiteralPath $aspNetCoreModulePath)) {
    throw 'Install the .NET 10 Hosting Bundle (including the ASP.NET Core Module for IIS), then rerun this script.'
}

try {
    Get-WebConfigurationProperty `
        -PSPath 'MACHINE/WEBROOT/APPHOST' `
        -Filter 'system.webServer/security/authentication/windowsAuthentication' `
        -Name 'enabled' | Out-Null
}
catch {
    throw 'IIS Windows Authentication is not installed. Add that IIS role service, then rerun this script.'
}

$stagingPath = Join-Path $env:TEMP ('WindgrassBPA-publish-' + [Guid]::NewGuid().ToString('N'))

try {
    New-Item -Path $stagingPath -ItemType Directory | Out-Null
    Copy-Item -Path (Join-Path $PublishPath '*') -Destination $stagingPath -Recurse

    $webConfigPath = Join-Path $stagingPath 'web.config'

    $webConfig = New-Object System.Xml.XmlDocument
    $webConfig.PreserveWhitespace = $true
    $webConfig.Load($webConfigPath)
    $aspNetCoreElement = $webConfig.SelectSingleNode('/configuration//system.webServer/aspNetCore')
    if ($null -eq $aspNetCoreElement) {
        throw 'The published web.config has no aspNetCore element; no IIS site was created.'
    }

    $environmentElement = $webConfig.SelectSingleNode(
        '/configuration//system.webServer/aspNetCore/environmentVariables')
    if ($null -eq $environmentElement) {
        $environmentElement = $webConfig.CreateElement('environmentVariables')
        $aspNetCoreElement.AppendChild($environmentElement) | Out-Null
    }

    $environmentSettings = @(
        @{ Name = 'ASPNETCORE_ENVIRONMENT'; Value = 'Production' },
        @{ Name = 'WindgrassBPA__LoopbackOnly'; Value = (-not $AllowRemote).ToString() }
    )
    if ($SetupGroupSid) {
        $environmentSettings += @{ Name = 'SetupGroupSid'; Value = $SetupGroupSid }
    }
    if (-not [string]::IsNullOrWhiteSpace($SqlServer)) {
        $connectionString = if ($LocalSql) {
            "Server=$SqlServer;Database=$SqlDatabase;Integrated Security=True;Encrypt=False;TrustServerCertificate=True"
        }
        else {
            "Server=$SqlServer;Database=$SqlDatabase;Integrated Security=True;Encrypt=True;TrustServerCertificate=False"
        }
        $environmentSettings += @{ Name = 'ConnectionStrings__WindgrassBPA'; Value = $connectionString }
    }

    foreach ($setting in $environmentSettings) {
        $environmentVariable = $environmentElement.SelectSingleNode(
            "environmentVariable[@name='$($setting.Name)']")
        if ($null -eq $environmentVariable) {
            $environmentVariable = $webConfig.CreateElement('environmentVariable')
            $environmentElement.AppendChild($environmentVariable) | Out-Null
        }

        $environmentVariable.SetAttribute('name', $setting.Name)
        $environmentVariable.SetAttribute('value', $setting.Value)
    }

    $webConfig.Save($webConfigPath)

    $poolIdentity = "IIS AppPool\$SiteName"
    New-WebAppPool -Name $SiteName | Out-Null
    Set-ItemProperty -Path "IIS:\AppPools\$SiteName" -Name managedRuntimeVersion -Value ''
    Set-ItemProperty -Path "IIS:\AppPools\$SiteName" -Name processModel.identityType -Value ApplicationPoolIdentity

    New-Item -Path $InstallPath -ItemType Directory | Out-Null
    Copy-Item -Path (Join-Path $stagingPath '*') -Destination $InstallPath -Recurse

    $aclOutput = & icacls.exe $InstallPath /grant "${poolIdentity}:(OI)(CI)(RX)" /T /C 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Could not grant read-only access to the published files for '$poolIdentity': $($aclOutput -join ' ')"
    }

    if ($CertificateThumbprint) {
        New-Website -Name $SiteName -PhysicalPath $InstallPath -ApplicationPool $SiteName `
            -IPAddress '*' -Port $Port -HostHeader $HostName -Ssl | Out-Null
        Stop-Website -Name $SiteName
        $bindingInformation = "*:$Port`:$HostName"
        Set-WebBinding -Name $SiteName -BindingInformation $bindingInformation -PropertyName sslFlags -Value 1
        $binding = Get-WebBinding -Name $SiteName -Protocol https |
            Where-Object { $_.bindingInformation -eq $bindingInformation }
        $binding.AddSslCertificate($CertificateThumbprint, 'My')
    }
    else {
        New-Website -Name $SiteName -PhysicalPath $InstallPath -ApplicationPool $SiteName `
            -IPAddress '*' -Port $Port -HostHeader $HostName | Out-Null
        Stop-Website -Name $SiteName
    }

    Set-WebConfigurationProperty `
        -PSPath 'MACHINE/WEBROOT/APPHOST' `
        -Location $SiteName `
        -Filter 'system.webServer/security/authentication/anonymousAuthentication' `
        -Name 'enabled' `
        -Value $false
    Set-WebConfigurationProperty `
        -PSPath 'MACHINE/WEBROOT/APPHOST' `
        -Location $SiteName `
        -Filter 'system.webServer/security/authentication/windowsAuthentication' `
        -Name 'enabled' `
        -Value $true

    Start-WebAppPool -Name $SiteName
    Start-Website -Name $SiteName

    $scheme = if ($CertificateThumbprint) { 'https' } else { 'http' }
    Write-Host "WindgrassBPA is deployed at $scheme`://$HostName`:$Port/"
    Write-Host "Physical path: $InstallPath"
    Write-Host "Application pool identity: $poolIdentity"
    if ([string]::IsNullOrWhiteSpace($SqlServer)) {
        Write-Host 'SQL Server is not configured; persistence features will remain unavailable.'
    }
    else {
        Write-Host 'The SQL connection uses Windows Integrated Authentication; grant the app-pool identity only the required database permissions.'
    }
}
finally {
    if (Test-Path -LiteralPath $stagingPath) {
        Remove-Item -LiteralPath $stagingPath -Recurse -Force
    }
}
