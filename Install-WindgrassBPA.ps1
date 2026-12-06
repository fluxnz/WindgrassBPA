#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SiteName,
    [Parameter(Mandatory = $true)][string]$HostName,
    [Parameter(Mandatory = $true)][int]$Port,
    [Parameter(Mandatory = $true)][string]$InstallPath,
    [string]$CertificateThumbprint,
    [switch]$AllowRemote,
    [switch]$AcceptSqlLicense,
    [string]$ServiceAccount
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'WorkerAccount.ps1')
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Invoke-WindowsOperation([string]$Name, [scriptblock]$Operation, [object[]]$Arguments = @()) {
    Write-Host "Starting: $Name"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $job = Start-Job -ScriptBlock $Operation -ArgumentList $Arguments
    try {
        while ($job.State -in @('NotStarted', 'Running')) {
            if (-not (Wait-Job -Job $job -Timeout 15)) {
                Write-Host "Still waiting for $Name ($([int]$timer.Elapsed.TotalSeconds) seconds). Windows may be busy or stalled."
            }
        }
        $result = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($job.State -ne 'Completed') {
            throw "$Name did not complete successfully (job state: $($job.State))."
        }
        Write-Host "Completed: $Name ($([int]$timer.Elapsed.TotalSeconds) seconds)."
        return $result
    }
    finally {
        Remove-Job -Job $job -Force
    }
}

function Ensure-WindowsClientFeature([string]$Feature) {
    $current = Invoke-WindowsOperation "checking Windows feature $Feature" {
        param($featureName)
        $ErrorActionPreference = 'Stop'
        Get-WindowsOptionalFeature -Online -FeatureName $featureName
    } @($Feature)
    if ($null -eq $current -or $null -eq $current.State) {
        throw "Windows returned no state for feature '$Feature'."
    }

    switch ([string]$current.State) {
        'Enabled' {
            Write-Host "Windows feature $Feature is already enabled; skipping installation."
            return
        }
        { $_ -in @('EnablePending', 'DisablePending') } {
            throw "Windows feature '$Feature' has a pending change. Restart Windows before continuing."
        }
        { $_ -in @('Disabled', 'DisabledWithPayloadRemoved') } {
            Write-Host "Windows feature $Feature is $($current.State); enabling it."
        }
        default {
            throw "Windows feature '$Feature' has an unexpected state '$($current.State)'."
        }
    }

    $result = Invoke-WindowsOperation "enabling Windows feature $Feature" {
        param($featureName)
        $ErrorActionPreference = 'Stop'
        Enable-WindowsOptionalFeature -Online -FeatureName $featureName -All -NoRestart
    } @($Feature)
    if ($null -eq $result) { throw "Windows feature '$Feature' returned no installation result." }
    if ($result.RestartNeeded) { throw "Windows feature '$Feature' requires a restart. Restart Windows before continuing." }
}

function Run-Installer([string]$Name, [string]$Path, [string[]]$Arguments) {
    Write-Host "Starting: $Name"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = if ($Arguments.Count -gt 0) {
        Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru
    } else {
        Start-Process -FilePath $Path -PassThru
    }
    while (-not $process.WaitForExit(15000)) {
        Write-Host "Still waiting for $Name ($([int]$timer.Elapsed.TotalSeconds) seconds). The installer may be busy or stalled."
    }
    if ($process.ExitCode -eq 3010) {
        throw "The installer '$Path' requires a reboot. Restart Windows and inspect the installation state before retrying."
    }
    if ($process.ExitCode -ne 0) {
        throw "The installer '$Path' failed with exit code $($process.ExitCode)."
    }
    Write-Host "Completed: $Name ($([int]$timer.Elapsed.TotalSeconds) seconds)."
}

function Get-BundledNmapStage([string]$BundlePath, [string]$WorkingPath) {
    $archive = Join-Path $BundlePath 'nmap-7.993-custom.zip'
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw 'The bundled Nmap archive is missing. Use the complete Windgrass BPA installer bundle.'
    }
    $localArchive = Join-Path $WorkingPath 'nmap-7.993-custom.zip'
    Copy-Item -LiteralPath $archive -Destination $localArchive
    if ((Get-FileHash -LiteralPath $localArchive -Algorithm SHA256).Hash -ne
        '603E3FF46DE81C161BB6ADE9B007EE0A2CA1AEE5D1BC91DC5190348A2CAFED3B') {
        throw 'The bundled Nmap archive failed its SHA-256 integrity check.'
    }
    $extract = Join-Path $WorkingPath 'nmap-extract'
    Expand-Archive -LiteralPath $localArchive -DestinationPath $extract
    $stage = Join-Path $extract 'nmap-7.993-built'
    foreach ($required in @('nmap.exe', 'nse_main.lua', 'nmap-service-probes', 'scripts\script.db',
            'nselib', 'libssh2.dll', 'libssl-3.dll', 'libcrypto-3.dll', 'zlibwapi.dll',
            'msvcp140.dll', 'vcruntime140.dll', 'LICENSE')) {
        if (-not (Test-Path -LiteralPath (Join-Path $stage $required))) {
            throw "The bundled Nmap archive is missing '$required'."
        }
    }
    Write-Host 'Verified the bundled source-built Nmap 7.993. Npcap will not be installed.'
    return $stage
}

function Assert-MicrosoftSignature([string]$Path, [switch]$AllowDotNetSigner) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
        throw "The downloaded package '$Path' has an invalid signature: $($signature.Status) ($($signature.StatusMessage))."
    }
    $signer = $signature.SignerCertificate
    $signerName = $signer.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($signerName -ne 'Microsoft Corporation' -and
        -not ($AllowDotNetSigner -and $signerName -eq '.NET' -and
            $signer.Subject -eq 'CN=.NET, O=Microsoft Corporation, L=Redmond, S=Washington, C=US')) {
        throw "The downloaded package '$Path' has an unexpected signing certificate: $($signer.Subject)."
    }
}

function Invoke-Sql([string]$Database, [string]$Command, [string]$Domain = '') {
    $connection = New-Object System.Data.SqlClient.SqlConnection
    $connection.ConnectionString = "Data Source=lpc:.\WindgrassBPA;Initial Catalog=$Database;Integrated Security=True;Encrypt=False;Connect Timeout=30"
    try {
        $connection.Open()
        $sql = $connection.CreateCommand()
        $sql.CommandTimeout = 120
        $sql.CommandText = $Command
        if ($Command.Contains('@domain')) {
            $parameter = $sql.Parameters.Add('@domain', [System.Data.SqlDbType]::NVarChar, 253)
            $parameter.Value = if ($Domain) { $Domain } else { [DBNull]::Value }
        }
        $sql.ExecuteNonQuery() | Out-Null
    }
    finally {
        $connection.Dispose()
    }
}

function Assert-SqlInstanceReady {
    Write-Host 'Checking the WindgrassBPA SQL Server instance and application database...'
    Invoke-Sql 'master' @'
IF IS_SRVROLEMEMBER(N'sysadmin') <> 1 OR IS_SRVROLEMEMBER(N'sysadmin') IS NULL
    THROW 50000, 'The installer requires SQL Server sysadmin access to the WindgrassBPA instance.', 1;
IF CAST(SERVERPROPERTY(N'EngineEdition') AS int) <> 4
    THROW 50001, 'The existing WindgrassBPA instance is not SQL Server Express.', 1;
IF EXISTS (SELECT 1 FROM sys.databases WHERE name = N'WindgrassBPA')
    THROW 50002, 'The WindgrassBPA database already exists. It will not be overwritten; remove it only after confirming its data is no longer needed.', 1;
'@
    Write-Host 'SQL Server Express is accessible and no WindgrassBPA database exists.'
}

function Start-WindgrassBPASqlService {
    $sqlService = Get-Service -Name 'MSSQL$WindgrassBPA'
    if ($sqlService.Status -ne 'Running') {
        Write-Host 'Starting the existing WindgrassBPA SQL Server service...'
        Start-Service -Name $sqlService.Name
    }
    $sqlService.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(60))
}

function Invoke-ServiceControl([string]$Arguments) {
    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    $startInfo.FileName = Join-Path $env:SystemRoot 'System32\sc.exe'
    $startInfo.Arguments = $Arguments
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    try {
        if (-not $process.Start()) { throw 'Could not start the Windows service control utility.' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $output = ($stdout.Result + $stderr.Result).Trim()
        if ($process.ExitCode -ne 0) {
            throw "Windows service control failed (exit code $($process.ExitCode)): $output"
        }
        if ($output) { Write-Host $output }
    }
    finally {
        $process.Dispose()
    }
}

function Assert-ProtectedToolParent([string]$Path) {
    $current = Get-Item -LiteralPath $Path -Force
    while ($null -ne $current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Tool installer parent '$($current.FullName)' is a reparse point."
        }
        $current = $current.Parent
    }
    $acl = Get-Acl -LiteralPath $Path
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        (New-Object Security.Principal.NTAccount('NT SERVICE', 'TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value)
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin $trusted) { throw "Tool installer parent '$Path' has an untrusted owner." }
    $writeMask = [long][Security.AccessControl.FileSystemRights]::Write -bor
        [long][Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [long][Security.AccessControl.FileSystemRights]::Delete -bor
        [long][Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [long][Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x50000000
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow' -or
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -notin $trusted -and (([long]$rule.FileSystemRights -band $writeMask) -ne 0)) {
            throw "Tool installer parent '$Path' grants write access to $sid."
        }
    }
}

function Invoke-SqlScript([string]$Database, [string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "The database schema script '$Path' was not found."
    }

    $scriptText = Get-Content -LiteralPath $Path -Raw
    $batches = @([regex]::Split($scriptText, '(?im)^\s*GO\s*(?:--.*)?$') |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    for ($index = 0; $index -lt $batches.Count; $index++) {
        $batch = $batches[$index]
        if (-not [string]::IsNullOrWhiteSpace($batch)) {
            Write-Host "Applying database schema batch $($index + 1) of $($batches.Count)..."
            Invoke-Sql $Database $batch
        }
    }
}

function Get-SqlExpressMedia([string]$WorkingPath, [string]$BundlePath) {
    $mediaExecutable = Join-Path $BundlePath 'SQLEXPR_x64_ENU.exe'
    if (Test-Path -LiteralPath $mediaExecutable -PathType Leaf) {
        Write-Host "Using bundled SQL Server Express Core media: $mediaExecutable"
    } else {
        Write-Host 'SQL Server Express Core media is not bundled; downloading it using the Download media option...'
        $sqlBootstrap = Join-Path $WorkingPath 'SQL2025-SSEI-Expr.exe'
        Invoke-WebRequest -Uri 'https://download.microsoft.com/download/2e652cd0-da06-4fc0-836a-b75ec45035a9/SQL2025-SSEI-Expr.exe' `
            -OutFile $sqlBootstrap -UseBasicParsing
        Assert-MicrosoftSignature $sqlBootstrap
        $mediaPath = Join-Path $WorkingPath 'media'
        New-Item -ItemType Directory -Path $mediaPath | Out-Null
        Run-Installer 'downloading SQL Server Express Core media' $sqlBootstrap @(
            '/ACTION=Download',
            "/MEDIAPATH=`"$mediaPath`"",
            '/MEDIATYPE=Core',
            '/QUIET'
        )
        $mediaExecutable = Join-Path $mediaPath 'SQLEXPR_x64_ENU.exe'
        if (-not (Test-Path -LiteralPath $mediaExecutable -PathType Leaf)) {
            throw 'The SQL Server Express Core media download did not produce SQLEXPR_x64_ENU.exe.'
        }
    }

    Assert-MicrosoftSignature $mediaExecutable
    return $mediaExecutable
}

$logDirectory = Join-Path $env:LOCALAPPDATA 'WindgrassBPA\Logs'
New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null
$logPath = Join-Path $logDirectory ("install-{0}-{1}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), [Guid]::NewGuid().ToString('N'))
Start-Transcript -LiteralPath $logPath | Out-Null
Write-Host "Installation log: $logPath"

try {
if (-not [Environment]::Is64BitOperatingSystem) { throw 'A 64-bit Windows installation is required.' }
$computer = Get-CimInstance Win32_ComputerSystem
if (-not $computer.PartOfDomain -or [string]::IsNullOrWhiteSpace($computer.Domain)) {
    throw 'WindgrassBPA requires a domain-joined Windows workstation or member server. Join this computer to an Active Directory domain before installing.'
}
Write-Host "Domain membership verified: $($computer.Domain)"
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'publish\WindgrassBPA.Web.dll'))) {
    throw 'The installer bundle has no published web application. Run Build-Installer.ps1 first.'
}

if ($siteName -notmatch '^[A-Za-z0-9._-]{1,60}$') { throw 'Site name must contain 1-60 letters, digits, dots, underscores or hyphens.' }
$groupName = "$siteName Setup Administrators"
if ($groupName.Length -gt 256) { throw 'Site name is too long for the local setup group.' }
if (Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue) {
    throw "Local group '$groupName' already exists; it will not be modified."
}
if ([Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns) { throw 'Enter a valid DNS host name.' }
if ($port -lt 1 -or $port -gt 65535) {
    throw 'Enter a port between 1 and 65535.'
}
$os = Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -eq 2) {
    throw 'The installer requires a workstation or member server; domain controllers do not support its local setup group.'
}
if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
    throw "Port $port is already in use. Choose another port."
}
$installPath = [IO.Path]::GetFullPath($installPath)
if (Test-Path -LiteralPath $installPath) { throw "The directory '$installPath' already exists; it will not be overwritten." }
$existingSqlService = Get-Service -Name 'MSSQL$WindgrassBPA' -ErrorAction SilentlyContinue
if (Get-Service -Name 'WindgrassBPADiscovery' -ErrorAction SilentlyContinue) {
    throw 'The WindgrassBPA discovery service already exists; the installer will not overwrite it.'
}
$toolParent = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if ([string]::IsNullOrWhiteSpace($toolParent)) { throw 'The Windows Program Files directory is unavailable.' }
Assert-ProtectedToolParent $toolParent
$toolInstallerPath = Join-Path $toolParent 'WindgrassBPA-ToolInstaller'
if ((Get-Service -Name 'WindgrassBPAToolInstaller' -ErrorAction SilentlyContinue) -or
    (Test-Path -LiteralPath $toolInstallerPath)) {
    throw 'The WindgrassBPA tool installer service or its protected directory already exists; it will not be overwritten.'
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'worker\WindgrassBPA.Worker.exe') -PathType Leaf)) {
    throw 'The installer bundle has no published discovery worker. Run Build-Installer.ps1 first.'
}
if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'monitor\WindgrassBPA-Monitor.exe') -PathType Leaf)) {
    throw 'The installer bundle has no service monitor. Run Build-Installer.ps1 first.'
}
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$monitorExecutable = Join-Path (Join-Path $installPath 'monitor') 'WindgrassBPA-Monitor.exe'
$expectedMonitorStartup = '"' + $monitorExecutable + '"'
if ((Get-Item -LiteralPath $runKey -ErrorAction Stop).GetValueNames() -contains 'WindgrassBPAServiceMonitor') {
    Write-Host 'The existing WindgrassBPA monitor startup entry will be updated after installation.'
}
if (Test-Path -LiteralPath "$env:SystemRoot\System32\inetsrv\config\applicationHost.config") {
    Import-Module WebAdministration
    if ((Get-Website -Name $siteName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath "IIS:\AppPools\$siteName")) {
        throw "The IIS site or app pool '$siteName' already exists; it will not be overwritten."
    }
}

$thumbprint = if ($CertificateThumbprint) { $CertificateThumbprint.Trim().Replace(' ', '') } else { '' }
if ($thumbprint) {
    if ($thumbprint -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Invalid certificate thumbprint.' }
    $certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$thumbprint"
    if (-not $certificate.HasPrivateKey -or $certificate.NotAfter -le (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) {
        throw 'The certificate must be valid and have a private key.'
    }
}
if ($AllowRemote -and -not $thumbprint) { throw 'Remote access requires an HTTPS certificate.' }
if (-not $thumbprint -and $hostName -ne 'localhost') {
    throw 'A certificate is required for a non-localhost DNS name.'
}
if (-not $AcceptSqlLicense) { throw 'SQL Server Express license terms must be accepted before installation.' }
if ($existingSqlService) {
    Write-Host 'Existing WindgrassBPA SQL Server instance found; checking whether it can be reused.'
    Start-WindgrassBPASqlService
    Assert-SqlInstanceReady
}
Write-Host 'Installing or checking dependencies, including the local SQL Server Express instance.'

$workingPath = Join-Path $env:TEMP ('WindgrassBPA-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workingPath | Out-Null
try {
    $nmapStage = Get-BundledNmapStage $PSScriptRoot $workingPath
    Write-Host 'Installing or checking IIS, Windows Authentication and Active Directory tools...'
    if ($os.ProductType -eq 1) {
        foreach ($feature in @('IIS-WebServerRole', 'IIS-WebServer', 'IIS-ManagementConsole', 'IIS-WindowsAuthentication')) {
            Ensure-WindowsClientFeature $feature
        }
        $rsat = Invoke-WindowsOperation 'checking Active Directory RSAT capability' {
            $ErrorActionPreference = 'Stop'
            Get-WindowsCapability -Online -Name 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'
        }
        if ($null -eq $rsat) { throw 'Windows returned no Active Directory RSAT capability result.' }
        Write-Host "Active Directory RSAT capability state: $($rsat.State)."
        if ($rsat.State -ne 'Installed') {
            $result = Invoke-WindowsOperation "installing Active Directory RSAT capability $($rsat.Name)" {
                param($capabilityName)
                $ErrorActionPreference = 'Stop'
                Add-WindowsCapability -Online -Name $capabilityName
            } @($rsat.Name)
            if ($null -eq $result) { throw 'Windows returned no Active Directory RSAT installation result.' }
            if ($result.RestartNeeded) { throw 'RSAT installation requires a restart. Restart Windows before continuing.' }
        } else {
            Write-Host 'Active Directory RSAT is already installed.'
        }
    } else {
        $features = Invoke-WindowsOperation 'checking server IIS, Windows Authentication and AD PowerShell features' {
            $ErrorActionPreference = 'Stop'
            Import-Module ServerManager
            Get-WindowsFeature Web-Server, Web-Mgmt-Console, Web-Windows-Auth, RSAT-AD-PowerShell
        }
        $missing = @()
        foreach ($feature in @('Web-Server', 'Web-Mgmt-Console', 'Web-Windows-Auth', 'RSAT-AD-PowerShell')) {
            $match = @($features | Where-Object { $_.Name -eq $feature })
            if ($match.Count -ne 1) { throw "Could not determine the state of server feature '$feature'." }
            if ($match[0].Installed) {
                Write-Host "Windows Server feature $feature is already installed; skipping installation."
            } else {
                Write-Host "Windows Server feature $feature is not installed."
                $missing += $feature
            }
        }
        if ($missing.Count -gt 0) {
            $result = Invoke-WindowsOperation "installing server features $($missing -join ', ')" {
                param($featureNames)
                $ErrorActionPreference = 'Stop'
                Import-Module ServerManager
                Install-WindowsFeature -Name $featureNames
            } @(,$missing)
            if ($null -eq $result) { throw 'Windows returned no server feature installation result.' }
            if (-not $result.Success) { throw 'Could not install required IIS and Active Directory Windows features.' }
            if ($result.RestartNeeded -eq 'Yes') { throw 'Windows features require a restart. Restart Windows before continuing.' }
        }
    }

    $runtimePath = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.AspNetCore.App'
    $modulePath = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
    $hasNet10Runtime = (Test-Path -LiteralPath $runtimePath -PathType Container) -and
        [bool](Get-ChildItem -LiteralPath $runtimePath -Directory | Where-Object { $_.Name -match '^10\.' } | Select-Object -First 1)
    if ($hasNet10Runtime -and (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
        Write-Host '.NET 10 ASP.NET Core runtime and IIS hosting module are already installed; skipping Hosting Bundle installation.'
    } else {
        Write-Host 'Checking Microsoft .NET 10 release metadata...'
        $metadata = Invoke-RestMethod 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json'
        $hosting = $metadata.releases | ForEach-Object { $_.'aspnetcore-runtime'.files } |
            Where-Object { $_.name -eq 'dotnet-hosting-win.exe' } | Select-Object -First 1
        if (-not $hosting -or -not $hosting.url -or -not $hosting.hash) { throw 'Could not find the .NET 10 Hosting Bundle in Microsoft release metadata.' }
        $hostingPath = Join-Path $workingPath 'dotnet-hosting.exe'
        Write-Host 'Downloading the .NET 10 Hosting Bundle...'
        Invoke-WebRequest -Uri $hosting.url -OutFile $hostingPath -UseBasicParsing
        Write-Host 'Verifying the .NET Hosting Bundle hash and signature...'
        if ((Get-FileHash -LiteralPath $hostingPath -Algorithm SHA512).Hash -ne $hosting.hash) {
            throw 'The .NET Hosting Bundle SHA-512 does not match Microsoft release metadata.'
        }
        Assert-MicrosoftSignature $hostingPath -AllowDotNetSigner
        Run-Installer 'installing the .NET 10 Hosting Bundle' $hostingPath @('/install', '/quiet', '/norestart')
    }

    if (-not (Test-Path -LiteralPath "$env:ProgramFiles\PowerShell\7\pwsh.exe")) {
        Write-Host 'Finding a stable PowerShell 7 x64 MSI...'
        $releases = Invoke-RestMethod 'https://api.github.com/repos/PowerShell/PowerShell/releases?per_page=100' -Headers @{ 'User-Agent' = 'WindgrassBPA-Installer' }
        $asset = $null
        $stableReleases = $releases | Where-Object { -not $_.draft -and -not $_.prerelease -and $_.tag_name -match '^v7\.\d+\.\d+$' } |
            Sort-Object { [version]($_.tag_name.Substring(1)) } -Descending
        foreach ($release in $stableReleases) {
            $expectedName = "PowerShell-$($release.tag_name.Substring(1))-win-x64.msi"
            $asset = $release.assets | Where-Object { $_.name -eq $expectedName } | Select-Object -First 1
            if ($asset) { break }
        }
        if (-not $asset) { throw 'Could not find a stable PowerShell 7 x64 MSI in the latest releases.' }
        Write-Host "Downloading $($asset.name)..."
        $msiPath = Join-Path $workingPath 'PowerShell.msi'
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $msiPath -UseBasicParsing
        Assert-MicrosoftSignature $msiPath
        Run-Installer 'installing PowerShell 7' "$env:SystemRoot\System32\msiexec.exe" @('/i', "`"$msiPath`"", '/qn', '/norestart')
        if (-not (Test-Path -LiteralPath "$env:ProgramFiles\PowerShell\7\pwsh.exe")) {
            throw 'PowerShell 7 installation did not produce the expected executable.'
        }
    } else {
        Write-Host 'PowerShell 7 is already installed; skipping installation.'
    }

    if ($existingSqlService) {
        Write-Host 'Reusing the existing WindgrassBPA SQL Server Express instance; SQL installation and media extraction are skipped.'
    } else {
        $mediaExecutable = Get-SqlExpressMedia $workingPath $PSScriptRoot
        $extractPath = Join-Path $workingPath 'sql-setup'
        New-Item -ItemType Directory -Path $extractPath | Out-Null
        Run-Installer 'extracting SQL Server Express Core media' $mediaExecutable @('/q', "/x:`"$extractPath`"")
        $sqlSetup = Join-Path $extractPath 'setup.exe'
        Assert-MicrosoftSignature $sqlSetup
        $administrators = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate(
            [Security.Principal.NTAccount]).Value
        Write-Host 'Installing SQL Server Express...'
        Run-Installer 'installing SQL Server Express' $sqlSetup @('/Q', '/ACTION=Install', '/FEATURES=SQLENGINE', '/INSTANCENAME=WindgrassBPA',
            "/SQLSYSADMINACCOUNTS=`"$administrators`"", '/IACCEPTSQLSERVERLICENSETERMS', '/TCPENABLED=0', '/NPENABLED=0')
    }

    Start-WindgrassBPASqlService
    Assert-SqlInstanceReady
    Write-Host 'Creating the application database and initial domain configuration...'
    Invoke-Sql 'master' 'CREATE DATABASE [WindgrassBPA]'
    Invoke-SqlScript 'WindgrassBPA' (Join-Path $PSScriptRoot 'WindgrassBPA.Schema.sql')
    $domain = $computer.Domain
    Invoke-Sql 'WindgrassBPA' 'CREATE TABLE dbo.ApplicationSettings (Id int NOT NULL PRIMARY KEY CHECK (Id = 1), DomainName nvarchar(253) NULL); INSERT dbo.ApplicationSettings (Id, DomainName) VALUES (1, @domain);' $domain

    $setupGroup = New-LocalGroup -Name $groupName -Description 'Can change WindgrassBPA discovery settings.'
    $installerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Add-LocalGroupMember -Group $groupName -Member $installerSid
    $arguments = @{
        PublishPath = (Join-Path $PSScriptRoot 'publish')
        InstallPath = $installPath
        HostName = $hostName
        Port = $port
        SiteName = $siteName
        SqlServer = 'lpc:.\WindgrassBPA'
        SqlDatabase = 'WindgrassBPA'
        LocalSql = $true
        AllowRemote = $AllowRemote
        SetupGroupSid = $setupGroup.SID.Value
    }
    if ($thumbprint) { $arguments.CertificateThumbprint = $thumbprint }
    Write-Host 'Creating the IIS site and granting its application pool database access...'
    & (Join-Path $PSScriptRoot 'Setup-IIS.ps1') @arguments
    $poolIdentity = "IIS AppPool\$siteName"
    Invoke-Sql 'master' @"
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$poolIdentity' AND (type <> 'U' OR is_disabled = 1))
    THROW 50003, 'The existing IIS app-pool SQL login is disabled or is not a Windows login.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$poolIdentity')
    CREATE LOGIN [$poolIdentity] FROM WINDOWS;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\NETWORK SERVICE' AND (type <> 'U' OR is_disabled = 1))
    THROW 50004, 'The existing NETWORK SERVICE SQL login is disabled or is not a Windows login.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\NETWORK SERVICE')
    CREATE LOGIN [NT AUTHORITY\NETWORK SERVICE] FROM WINDOWS;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\SYSTEM' AND (type <> 'U' OR is_disabled = 1))
    THROW 50006, 'The existing SYSTEM SQL login is disabled or is not a Windows login.', 1;
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\SYSTEM')
    CREATE LOGIN [NT AUTHORITY\SYSTEM] FROM WINDOWS;
"@
    Invoke-Sql 'WindgrassBPA' "CREATE USER [$poolIdentity] FOR LOGIN [$poolIdentity]; GRANT SELECT, UPDATE ON dbo.ApplicationSettings TO [$poolIdentity]; GRANT SELECT, INSERT ON dbo.Domains TO [$poolIdentity]; GRANT SELECT, INSERT ON dbo.ScanHistory TO [$poolIdentity]; GRANT SELECT ON dbo.Users TO [$poolIdentity]; GRANT SELECT ON dbo.Computers TO [$poolIdentity]; GRANT SELECT ON dbo.Groups TO [$poolIdentity]; GRANT SELECT ON dbo.Findings TO [$poolIdentity]; GRANT SELECT ON dbo.DiscoveryModuleSnapshots TO [$poolIdentity]; GRANT SELECT, INSERT, DELETE ON dbo.ExternalSystems TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.AiAssistantProfiles TO [$poolIdentity]; CREATE USER [NT AUTHORITY\NETWORK SERVICE] FOR LOGIN [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.ApplicationSettings TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.Domains TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.ScanHistory TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.Users TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.Computers TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.Groups TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.DiscoveryModuleSnapshots TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT, UPDATE ON dbo.AiInsightConfigurations TO [$poolIdentity]; GRANT SELECT ON dbo.AiDiscoveryInsights TO [$poolIdentity]; GRANT UPDATE ON dbo.AiDiscoveryInsights (ScanId) TO [$poolIdentity]; GRANT SELECT ON dbo.AiInsightConfigurations TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.AiAssistantProfiles (Id, Name, Location, Provider, BaseAddress, Model, Revision) TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.AiDiscoveryInsights TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.Findings TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT ON dbo.AiInsightActivities TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE ON dbo.AiInsightActivities TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT, UPDATE ON dbo.FrameworkSelections TO [$poolIdentity]; GRANT SELECT ON dbo.FrameworkSelections TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.FrameworkControls TO [$poolIdentity]; GRANT SELECT ON dbo.FrameworkControls TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT ON dbo.AiFindings TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE ON dbo.AiFindings TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT ON dbo.EventLogCredentials (Id, Account) TO [$poolIdentity]; GRANT INSERT, UPDATE ON dbo.EventLogCredentials TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.EventLogReports TO [$poolIdentity]; GRANT SELECT, INSERT ON dbo.EventLogRuns TO [$poolIdentity]; GRANT SELECT ON dbo.EventLogCredentials TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.EventLogReports TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, UPDATE ON dbo.EventLogRuns TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.DomainControllers TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.OrganizationalUnits TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.GroupMembership TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT ON dbo.FindingEvidence TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.TaskSchedules TO [$poolIdentity]; GRANT SELECT, UPDATE ON dbo.TaskSchedules TO [NT AUTHORITY\NETWORK SERVICE]; GRANT INSERT ON dbo.EventLogRuns TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT ON dbo.SmtpSettings (Id, Host, Port, UseTls, FromAddress, Recipients, UserName, LockedAccounts, SensitiveGroups, AlertWebhookId) TO [$poolIdentity]; GRANT SELECT ON dbo.WebhookEndpoints (Id, Kind, Name, Enabled, Url, Target, Sender, HasSecret, UpdatedAtUtc) TO [$poolIdentity]; GRANT INSERT, UPDATE, DELETE ON dbo.WebhookEndpoints TO [$poolIdentity]; GRANT SELECT ON dbo.WebhookEndpoints TO [NT AUTHORITY\NETWORK SERVICE]; GRANT INSERT, UPDATE ON dbo.SmtpSettings TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE ON dbo.EmailDeliveries TO [$poolIdentity]; GRANT SELECT ON dbo.SmtpSettings TO [NT AUTHORITY\NETWORK SERVICE]; GRANT SELECT, INSERT, UPDATE ON dbo.EmailDeliveries TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT, UPDATE ON dbo.ScanSettings TO [$poolIdentity]; GRANT SELECT, INSERT, UPDATE ON dbo.ScanSettings TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "CREATE USER [NT AUTHORITY\SYSTEM] FOR LOGIN [NT AUTHORITY\SYSTEM]; GRANT SELECT, INSERT, UPDATE ON dbo.ToolInstallRequests TO [$poolIdentity]; GRANT SELECT, UPDATE ON dbo.ToolInstallRequests TO [NT AUTHORITY\SYSTEM];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT ON dbo.DiscoveryRecords TO [$poolIdentity]; GRANT SELECT, INSERT, DELETE ON dbo.DiscoveryRecords TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT ON dbo.NmapScans TO [$poolIdentity]; GRANT SELECT, UPDATE ON dbo.NmapScans TO [NT AUTHORITY\NETWORK SERVICE];"
    Invoke-Sql 'WindgrassBPA' "GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.AutomatedQuestions TO [$poolIdentity]; GRANT SELECT, UPDATE ON dbo.AutomatedQuestions TO [NT AUTHORITY\NETWORK SERVICE];"

    $workerPath = Join-Path $installPath 'worker'
    New-Item -ItemType Directory -Path $workerPath | Out-Null
    Copy-Item -Path (Join-Path $PSScriptRoot 'worker\*') -Destination $workerPath -Recurse
    New-Item -ItemType Directory -Path (Join-Path $workerPath 'tools') -Force | Out-Null
    Copy-Item -LiteralPath $nmapStage -Destination (Join-Path $workerPath 'tools\nmap') -Recurse
    $workerSettings = @{
        ConnectionStrings = @{
            WindgrassBPA = 'Server=lpc:.\WindgrassBPA;Database=WindgrassBPA;Integrated Security=True;Encrypt=False;TrustServerCertificate=True'
        }
    } | ConvertTo-Json -Depth 3
    Set-Content -LiteralPath (Join-Path $workerPath 'appsettings.Production.json') -Value $workerSettings -Encoding UTF8
    $workerAcl = & icacls.exe $workerPath /grant 'NT AUTHORITY\NETWORK SERVICE:(OI)(CI)(RX)' /T /C 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Could not grant the discovery service read access to its program files: $($workerAcl -join ' ')"
    }

    $workerExecutable = Join-Path $workerPath 'WindgrassBPA.Worker.exe'
    $serviceBinaryPathArgument = '"\"' + $workerExecutable + '\""'
    Write-Host 'Registering the WindgrassBPA discovery service...'
    Invoke-ServiceControl ('create WindgrassBPADiscovery binPath= ' + $serviceBinaryPathArgument +
        ' start= auto obj= "NT AUTHORITY\NETWORK SERVICE" DisplayName= "WindgrassBPA Discovery"')
    Invoke-ServiceControl 'description WindgrassBPADiscovery "Collects read-only Active Directory inventory and generates configured local AI insights."'
    Invoke-ServiceControl 'config WindgrassBPADiscovery depend= MSSQL$WindgrassBPA'
    Invoke-ServiceControl 'failure WindgrassBPADiscovery reset= 86400 actions= restart/60000/restart/60000/restart/60000'
    if ($ServiceAccount) {
        try { Set-WorkerServiceAccount $ServiceAccount $env:WINDGRASSBPA_SERVICE_PASSWORD $workerPath }
        finally { Remove-Item Env:\WINDGRASSBPA_SERVICE_PASSWORD -ErrorAction SilentlyContinue }
        Write-Host "The discovery service runs as $ServiceAccount; extended read-only checks can be enabled in Settings."
    }
    Start-Service -Name WindgrassBPADiscovery
    (Get-Service -Name WindgrassBPADiscovery).WaitForStatus(
        [ServiceProcess.ServiceControllerStatus]::Running,
        [TimeSpan]::FromSeconds(30))

    Write-Host 'Installing the restricted Windows tool installation service...'
    New-Item -ItemType Directory -Path $toolInstallerPath -ErrorAction Stop | Out-Null
    $toolAcl = & icacls.exe $toolInstallerPath /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not secure the tool installer directory: $($toolAcl -join ' ')" }
    Copy-Item -Path (Join-Path $PSScriptRoot 'worker\*') -Destination $toolInstallerPath -Recurse -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $toolInstallerPath 'appsettings.Production.json') -Value $workerSettings -Encoding UTF8
    $toolExecutable = Join-Path $toolInstallerPath 'WindgrassBPA.Worker.exe'
    $toolBinaryArgument = '"\"' + $toolExecutable + '\" --tool-installer"'
    Invoke-ServiceControl ('create WindgrassBPAToolInstaller binPath= ' + $toolBinaryArgument +
        ' start= auto obj= LocalSystem DisplayName= "WindgrassBPA Windows Tool Installer"')
    Invoke-ServiceControl 'description WindgrassBPAToolInstaller "Installs only supported Windows management features requested by a WindgrassBPA setup administrator."'
    Invoke-ServiceControl 'config WindgrassBPAToolInstaller depend= MSSQL$WindgrassBPA'
    Invoke-ServiceControl 'failure WindgrassBPAToolInstaller reset= 86400 actions= restart/60000/restart/60000/restart/60000'
    Start-Service -Name WindgrassBPAToolInstaller
    (Get-Service -Name WindgrassBPAToolInstaller).WaitForStatus(
        [ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))

    $monitorPath = Join-Path $installPath 'monitor'
    New-Item -ItemType Directory -Path $monitorPath | Out-Null
    Copy-Item -Path (Join-Path $PSScriptRoot 'monitor\*') -Destination $monitorPath -Recurse
    New-ItemProperty -LiteralPath $runKey -Name 'WindgrassBPAServiceMonitor' `
        -Value $expectedMonitorStartup -PropertyType String -Force -ErrorAction Stop | Out-Null
    Write-Host "Service monitor installed at '$monitorExecutable'; it starts when a user signs in."

    $scheme = if ($thumbprint) { 'https' } else { 'http' }
    $url = "$scheme`://$hostName`:$port/"
    Write-Host "Checking the authenticated site at $url..."
    $request = [Net.HttpWebRequest]::Create($url)
    $request.Proxy = $null
    $request.Credentials = [Net.CredentialCache]::DefaultCredentials
    $request.Timeout = 60000
    $response = $request.GetResponse()
    try {
        $reader = New-Object IO.StreamReader($response.GetResponseStream())
        try { $html = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if ($response.StatusCode -ne [Net.HttpStatusCode]::OK -or $html -match 'Domain:\s*Unavailable') {
            throw 'The site did not return a healthy dashboard with database access.'
        }
    } finally { $response.Dispose() }
    Write-Host "Installation verified at $url. Members of '$groupName' can manage AI settings."
    Write-Host 'Sign out and back in if your current session does not yet include the new setup group.'
    Write-Host 'The standalone read-only discovery service is running.'
}
finally {
    if (Test-Path -LiteralPath $workingPath) {
        Remove-Item -LiteralPath $workingPath -Recurse -Force
    }
}
}
catch {
    Write-Host "Installation failed: $($_.Exception.Message)"
    throw
}
finally {
    Stop-Transcript | Out-Null
}
