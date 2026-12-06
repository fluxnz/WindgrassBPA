#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]{1,60}$')]
    [string]$SiteName,
    [Parameter(Mandatory = $true)]
    [string]$InstallPath
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Write-UninstallStep([string]$Message) {
    Write-Host "Uninstall: $Message"
}

function Get-DatabaseOwnershipState {
    $connection = New-Object System.Data.SqlClient.SqlConnection
    $connection.ConnectionString = 'Data Source=lpc:.\WindgrassBPA;Initial Catalog=master;Integrated Security=True;Encrypt=False;Connect Timeout=10'
    try {
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandText = "SELECT DB_ID(N'WindgrassBPA')"
        $databaseId = $command.ExecuteScalar()
        if ($null -eq $databaseId -or $databaseId -is [DBNull]) {
            return 0
        }

        $connection.ChangeDatabase('WindgrassBPA')
        $command.CommandText = "SELECT OBJECT_ID(N'dbo.ApplicationSettings', N'U')"
        $settingsTableId = $command.ExecuteScalar()
        if ($null -eq $settingsTableId -or $settingsTableId -is [DBNull]) {
            return -1
        }

        $command.CommandText = 'SELECT CASE WHEN EXISTS (SELECT 1 FROM dbo.ApplicationSettings WHERE Id = 1) THEN 1 ELSE 0 END'
        if ([int]$command.ExecuteScalar() -eq 1) {
            return 1
        }
        return -1
    }
    finally {
        $connection.Dispose()
    }
}

function Invoke-Sql([string]$CommandText) {
    $connection = New-Object System.Data.SqlClient.SqlConnection
    $connection.ConnectionString = 'Data Source=lpc:.\WindgrassBPA;Initial Catalog=master;Integrated Security=True;Encrypt=False;Connect Timeout=10'
    try {
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandTimeout = 120
        $command.CommandText = $CommandText
        $command.ExecuteNonQuery() | Out-Null
    }
    finally {
        $connection.Dispose()
    }
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the uninstaller from an elevated process.'
}

if ([string]::IsNullOrWhiteSpace($InstallPath)) {
    throw 'Enter the installation directory used by this WindgrassBPA installation.'
}
$InstallPath = [IO.Path]::GetFullPath($InstallPath).TrimEnd('\')
$systemRoot = [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
$programFiles = [IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\')
$driveRoot = [IO.Path]::GetPathRoot($InstallPath).TrimEnd('\')
if ([string]::IsNullOrWhiteSpace($InstallPath) -or
    $InstallPath.Equals($driveRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $InstallPath.Equals($systemRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $InstallPath.Equals($programFiles, [StringComparison]::OrdinalIgnoreCase) -or
    $InstallPath.Equals("$env:SystemDrive\inetpub", [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to remove unsafe installation directory '$InstallPath'."
}

$sitePath = $null
$siteExists = $false
$appPoolExists = $false
$serviceExists = $false
$toolServiceExists = $false
$toolInstallerPath = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'WindgrassBPA-ToolInstaller'
$appFilesExist = $false
$groupName = "$SiteName Setup Administrators"
$runKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$monitorExecutable = Join-Path $InstallPath 'monitor\WindgrassBPA-Monitor.exe'
$monitorStartup = (Get-ItemProperty -LiteralPath $runKey -Name 'WindgrassBPAServiceMonitor' -ErrorAction SilentlyContinue).WindgrassBPAServiceMonitor
if ($null -ne $monitorStartup -and $monitorStartup -ne ('"' + $monitorExecutable + '"')) {
    throw 'The service monitor startup entry points outside this installation; it will not be removed.'
}
$groupExists = $null -ne (Get-LocalGroup -Name $groupName -ErrorAction SilentlyContinue)
$service = Get-CimInstance Win32_Service -Filter "Name='WindgrassBPADiscovery'" -ErrorAction SilentlyContinue
if ($service) {
    $serviceExists = $true
    $serviceExecutable = [regex]::Match(
        $service.PathName,
        '^\s*"?(.+?\.exe)"?(?:\s|$)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Groups[1].Value
    if (-not $serviceExecutable -or
        -not [IO.Path]::GetFullPath($serviceExecutable).Equals(
            (Join-Path $InstallPath 'worker\WindgrassBPA.Worker.exe'),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The WindgrassBPA discovery service points outside this installation directory; it will not be removed.'
    }
}

$toolService = Get-CimInstance Win32_Service -Filter "Name='WindgrassBPAToolInstaller'" -ErrorAction SilentlyContinue
if ($toolService) {
    $toolExecutable = [regex]::Match($toolService.PathName, '^\s*"?(.+?\.exe)"?(?:\s|$)',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Groups[1].Value
    if (-not $toolExecutable -or
        -not [IO.Path]::GetFullPath($toolExecutable).Equals(
            (Join-Path $toolInstallerPath 'WindgrassBPA.Worker.exe'), [StringComparison]::OrdinalIgnoreCase) -or
        $toolService.PathName -notmatch '(?:^|\s)--tool-installer(?:\s|$)') {
        throw 'The Windows tool installer service points outside its expected location; it will not be removed.'
    }
    if (Test-Path -LiteralPath $toolInstallerPath) {
        $toolDirectory = Get-Item -LiteralPath $toolInstallerPath -Force
        if (($toolDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'The Windows tool installer directory is a reparse point; it will not be removed.'
        }
    }
    $toolServiceExists = $true
}

if (Test-Path -LiteralPath $InstallPath -PathType Container) {
    $directory = Get-Item -LiteralPath $InstallPath -Force
    if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'The installation directory is a reparse point; refusing to remove it.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $InstallPath 'WindgrassBPA.Web.dll') -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $InstallPath 'web.config') -PathType Leaf)) {
        throw "The directory '$InstallPath' does not contain the expected WindgrassBPA application files."
    }
    $appFilesExist = $true
}

Import-Module WebAdministration -ErrorAction Stop
$website = Get-Website -Name $SiteName -ErrorAction SilentlyContinue
if ($website) {
    $siteExists = $true
    $sitePath = [IO.Path]::GetFullPath(
        [Environment]::ExpandEnvironmentVariables([string]$website.PhysicalPath)).TrimEnd('\')
    if (-not $sitePath.Equals($InstallPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw "IIS site '$SiteName' points to '$sitePath', not '$InstallPath'; no resources were removed."
    }
    if (-not ([string]$website.ApplicationPool).Equals($SiteName, [StringComparison]::OrdinalIgnoreCase)) {
        throw "IIS site '$SiteName' uses an unexpected app pool; no resources were removed."
    }
}

$appPoolExists = Test-Path -LiteralPath "IIS:\AppPools\$SiteName"
if ($appPoolExists -and -not $siteExists) {
    throw "IIS app pool '$SiteName' exists without its site; ownership cannot be confirmed, so it will not be removed."
}

$sqlService = Get-Service -Name 'MSSQL$WindgrassBPA' -ErrorAction SilentlyContinue
$databaseState = 0
if ($sqlService) {
    if ($sqlService.Status -ne [ServiceProcess.ServiceControllerStatus]::Running) {
        throw 'SQL Server instance WindgrassBPA is stopped. Start it and retry so the uninstaller can verify and delete only the WindgrassBPA database.'
    }
    $databaseState = Get-DatabaseOwnershipState
    if ($databaseState -eq -1) {
        throw 'A database named WindgrassBPA exists, but its WindgrassBPA application settings marker is missing. It will not be deleted.'
    }
}

if (-not ($siteExists -or $appFilesExist -or $serviceExists -or $toolServiceExists -or $groupExists -or $databaseState -eq 1)) {
    throw 'No WindgrassBPA installation matching the selected site and directory was found.'
}

if ($null -ne $monitorStartup) {
    Write-UninstallStep 'removing the service monitor startup entry'
    Remove-ItemProperty -LiteralPath $runKey -Name 'WindgrassBPAServiceMonitor'
}
foreach ($monitor in @(Get-CimInstance Win32_Process -Filter "Name='WindgrassBPA-Monitor.exe'" | Where-Object {
    $_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath).Equals($monitorExecutable, [StringComparison]::OrdinalIgnoreCase)
})) {
    Write-UninstallStep "stopping service monitor process $($monitor.ProcessId)"
    Stop-Process -Id $monitor.ProcessId -ErrorAction Stop
}

Write-UninstallStep "stopping the WindgrassBPA discovery service"
if ($serviceExists) {
    $workerService = Get-Service -Name 'WindgrassBPADiscovery'
    if ($workerService.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name 'WindgrassBPADiscovery'
        $workerService.WaitForStatus(
            [ServiceProcess.ServiceControllerStatus]::Stopped,
            [TimeSpan]::FromSeconds(30))
    }
    $deleteResult = & sc.exe delete WindgrassBPADiscovery 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "Could not remove the WindgrassBPA discovery service: $($deleteResult -join ' ')"
    }
}

if ($toolServiceExists) {
    Write-UninstallStep 'stopping the Windows tool installation service'
    $toolWindowsService = Get-Service -Name 'WindgrassBPAToolInstaller'
    if ($toolWindowsService.Status -ne [ServiceProcess.ServiceControllerStatus]::Stopped) {
        Stop-Service -Name 'WindgrassBPAToolInstaller'
        $toolWindowsService.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
    }
    $deleteResult = & sc.exe delete WindgrassBPAToolInstaller 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Could not remove the Windows tool installation service: $($deleteResult -join ' ')" }
    if (Test-Path -LiteralPath $toolInstallerPath) { Remove-Item -LiteralPath $toolInstallerPath -Recurse -Force }
}

if ($siteExists) {
    Write-UninstallStep "stopping and removing IIS site '$SiteName'"
    if ($appPoolExists) { Stop-WebAppPool -Name $SiteName }
    Stop-Website -Name $SiteName
}

if ($databaseState -eq 1) {
    Write-UninstallStep 'deleting the WindgrassBPA application database and its data'
    Invoke-Sql @"
ALTER DATABASE [WindgrassBPA] SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
DROP DATABASE [WindgrassBPA];
"@
}

if ($siteExists) {
    Remove-Website -Name $SiteName
    if ($appPoolExists) { Remove-WebAppPool -Name $SiteName }
}

if ($groupExists) {
    Write-UninstallStep "removing local group '$groupName'"
    Remove-LocalGroup -Name $groupName
}

if ($appFilesExist) {
    Write-UninstallStep "removing application files from '$InstallPath' (SQL Server, .NET, PowerShell, IIS and RSAT are retained)"
    Remove-Item -LiteralPath $InstallPath -Recurse -Force
}

if ($sqlService) {
    $poolLogin = "IIS AppPool\$SiteName"
    Write-UninstallStep "removing the IIS app-pool SQL login for '$SiteName'"
    Invoke-Sql @"
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$poolLogin')
    DROP LOGIN [$poolLogin];
"@
}

# Best effort: remove the SQL Server Express instance and database left by the pre-2.1 product (Hooch's AD).
function Remove-LegacyHoochsInstance {
    $legacyInstance = 'HOOCHSAD'
    if (-not (Get-Service -Name "MSSQL`$$legacyInstance" -ErrorAction SilentlyContinue)) { return }
    Write-UninstallStep "found the legacy SQL Server instance '$legacyInstance'; removing it"
    try {
        Start-Service -Name "MSSQL`$$legacyInstance" -ErrorAction SilentlyContinue
        $connection = New-Object System.Data.SqlClient.SqlConnection
        $connection.ConnectionString = "Data Source=lpc:.\$legacyInstance;Initial Catalog=master;Integrated Security=True;Encrypt=False;Connect Timeout=10"
        $connection.Open()
        try {
            $command = $connection.CreateCommand()
            $command.CommandTimeout = 120
            $command.CommandText = "SELECT name FROM sys.databases WHERE database_id > 4"
            $names = @(); $reader = $command.ExecuteReader()
            while ($reader.Read()) { $names += $reader.GetString(0) }
            $reader.Dispose()
            # Only the legacy application database is dropped; any other database keeps the instance in place.
            foreach ($name in $names | Where-Object { $_ -eq 'HoochsAD' }) {
                Write-UninstallStep "deleting the legacy database '$name'"
                $command.CommandText = "ALTER DATABASE [$name] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$name];"
                $command.ExecuteNonQuery() | Out-Null
            }
            $command.CommandText = "SELECT COUNT(*) FROM sys.databases WHERE database_id > 4"
            $remaining = [int]$command.ExecuteScalar()
        }
        finally { $connection.Dispose() }
        if ($remaining -gt 0) {
            Write-UninstallStep "the legacy instance still holds $remaining other database(s); the instance was left in place"
            return
        }
        $setup = Get-ChildItem "$env:ProgramFiles\Microsoft SQL Server\*\Setup Bootstrap\*\setup.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $setup) { Write-UninstallStep 'SQL Server setup was not found; remove the legacy instance from Apps & features'; return }
        $process = Start-Process -FilePath $setup.FullName -ArgumentList @('/Q', '/ACTION=Uninstall', '/FEATURES=SQLENGINE', "/INSTANCENAME=$legacyInstance", '/IACCEPTSQLSERVERLICENSETERMS') -Wait -PassThru
        if ($process.ExitCode -ne 0) { Write-UninstallStep "the legacy instance uninstall exited with code $($process.ExitCode); remove it from Apps & features" }
    }
    catch { Write-UninstallStep "could not remove the legacy instance '$legacyInstance': $($_.Exception.Message)" }
}
Remove-LegacyHoochsInstance

Write-UninstallStep 'completed; installed dependencies and Windows features were left in place'
