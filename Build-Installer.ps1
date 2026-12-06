[CmdletBinding()]
param(
    [string]$OutputPath = 'artifacts\installer',
    [string]$NmapArchive,
    [string]$NmapSource,
    [switch]$NoRestore
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not $NmapArchive -and -not $NmapSource) {
    $NmapArchive = Join-Path $root 'artifacts\nmap-7.993-custom.zip'
    $NmapSource = Join-Path $root 'artifacts\nmap-7.993.tgz'
}
if (-not $NmapArchive -or -not $NmapSource -or
    -not (Test-Path -LiteralPath $NmapArchive -PathType Leaf) -or -not (Test-Path -LiteralPath $NmapSource -PathType Leaf)) {
    throw 'Both cached source-built Nmap archives are required. Supply NmapArchive and NmapSource; Nmap is not downloaded.'
}
if ((Get-FileHash -LiteralPath $NmapArchive -Algorithm SHA256).Hash -ne
    '603E3FF46DE81C161BB6ADE9B007EE0A2CA1AEE5D1BC91DC5190348A2CAFED3B') {
    throw 'The compiled Nmap archive does not match the installer integrity check.'
}
if ((Get-FileHash -LiteralPath $NmapSource -Algorithm SHA256).Hash -ne
    'B9477F6208CD67F6DE6D0B58CECD61284947F9728B9B3D446BFA6030DA088027') {
    throw 'The Nmap source archive does not match the expected 7.993 release.'
}
$output = if ([IO.Path]::IsPathRooted($OutputPath)) {
    [IO.Path]::GetFullPath($OutputPath)
} else {
    [IO.Path]::GetFullPath((Join-Path $root $OutputPath))
}
$staging = Join-Path ([IO.Path]::GetDirectoryName($output)) (
    ".$([IO.Path]::GetFileName($output))-building-$([Guid]::NewGuid().ToString('N'))")
New-Item -ItemType Directory -Path $staging | Out-Null
try {
    $webProject = Join-Path $root 'WindgrassBPA.Web\WindgrassBPA.Web.csproj'
    $workerProject = Join-Path $root 'WindgrassBPA.Worker\WindgrassBPA.Worker.csproj'
    $installerProject = Join-Path $root 'WindgrassBPA.Installer\WindgrassBPA.Installer.csproj'
    $monitorProject = Join-Path $root 'WindgrassBPA.Monitor\WindgrassBPA.Monitor.csproj'
    if (-not $NoRestore) {
        & dotnet restore $webProject --source 'https://api.nuget.org/v3/index.json'
        if ($LASTEXITCODE -ne 0) { throw "Web restore failed with exit code $LASTEXITCODE." }
    }
    & dotnet publish $webProject -c Release --no-restore -o (Join-Path $staging 'publish')
    if ($LASTEXITCODE -ne 0) { throw "Web publish failed with exit code $LASTEXITCODE." }
    if (-not $NoRestore) {
        & dotnet restore $workerProject -r win-x64 --source 'https://api.nuget.org/v3/index.json'
        if ($LASTEXITCODE -ne 0) { throw "Worker restore failed with exit code $LASTEXITCODE." }
    }
    & dotnet publish $workerProject -c Release -r win-x64 --no-restore -o (Join-Path $staging 'worker')
    if ($LASTEXITCODE -ne 0) { throw "Worker publish failed with exit code $LASTEXITCODE." }
    if (-not $NoRestore) {
        & dotnet restore $monitorProject -r win-x64 -p:PublishSingleFile=true -p:SelfContained=true `
            --source 'https://api.nuget.org/v3/index.json'
        if ($LASTEXITCODE -ne 0) { throw "Monitor restore failed with exit code $LASTEXITCODE." }
    }
    & dotnet publish $monitorProject -c Release -r win-x64 --self-contained true --no-restore `
        -p:PublishSingleFile=true -o (Join-Path $staging 'monitor')
    if ($LASTEXITCODE -ne 0) { throw "Monitor publish failed with exit code $LASTEXITCODE." }
    if (-not $NoRestore) {
        & dotnet restore $installerProject -r win-x64 -p:PublishSingleFile=true -p:SelfContained=true `
            --source 'https://api.nuget.org/v3/index.json'
        if ($LASTEXITCODE -ne 0) { throw "Installer restore failed with exit code $LASTEXITCODE." }
    }
    & dotnet publish $installerProject -c Release -r win-x64 --self-contained true --no-restore `
        -p:PublishSingleFile=true -o $staging
    if ($LASTEXITCODE -ne 0) { throw "Installer publish failed with exit code $LASTEXITCODE." }
    Copy-Item -LiteralPath (Join-Path $root 'Install-WindgrassBPA.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'Install-WindgrassBPA-Monitor.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'Setup-IIS.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'WorkerAccount.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'Set-WindgrassBPAServiceAccount.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'Uninstall-WindgrassBPA.ps1') -Destination $staging
    Copy-Item -LiteralPath (Join-Path $root 'WindgrassBPA.Infrastructure\Data\Migrations\WindgrassBPA.Schema.sql') `
        -Destination (Join-Path $staging 'WindgrassBPA.Schema.sql')
    $sqlMedia = @(
        (Join-Path $root 'SQLEXPR_x64_ENU.exe'),
        (Join-Path $root 'artifacts\SQLEXPR_x64_ENU.exe'),
        (Join-Path $root 'artifacts\installer\SQLEXPR_x64_ENU.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    $bundleFiles = @(
        (Join-Path $staging 'WindgrassBPA-Setup.exe'),
        (Join-Path $staging 'Install-WindgrassBPA.ps1'),
        (Join-Path $staging 'Install-WindgrassBPA-Monitor.ps1'),
        (Join-Path $staging 'Setup-IIS.ps1'),
        (Join-Path $staging 'WorkerAccount.ps1'),
        (Join-Path $staging 'Set-WindgrassBPAServiceAccount.ps1'),
        (Join-Path $staging 'Uninstall-WindgrassBPA.ps1'),
        (Join-Path $staging 'WindgrassBPA.Schema.sql'),
        (Join-Path $staging 'worker'),
        (Join-Path $staging 'monitor'),
        (Join-Path $staging 'publish')
    )
    Copy-Item -LiteralPath $NmapArchive -Destination (Join-Path $staging 'nmap-7.993-custom.zip')
    Copy-Item -LiteralPath $NmapSource -Destination (Join-Path $staging 'nmap-7.993-source.tgz')
    $bundleFiles += Join-Path $staging 'nmap-7.993-custom.zip'
    $bundleFiles += Join-Path $staging 'nmap-7.993-source.tgz'
    Write-Host 'Bundled verified source-built Nmap 7.993 and its source archive; Npcap is not included.'
    if ($sqlMedia) {
        $signature = Get-AuthenticodeSignature -LiteralPath $sqlMedia
        $productName = (Get-Item -LiteralPath $sqlMedia).VersionInfo.ProductName
        if ($signature.Status -ne 'Valid' -or
            $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation' -or
            $productName -notmatch 'SQL Server 2025\s+Express') {
            throw "Local SQL media '$sqlMedia' is not a valid Microsoft SQL Server 2025 Express package."
        }
        Copy-Item -LiteralPath $sqlMedia -Destination (Join-Path $staging 'SQLEXPR_x64_ENU.exe')
        $bundleFiles += Join-Path $staging 'SQLEXPR_x64_ENU.exe'
        Write-Host 'Bundled the verified local SQL Server 2025 Express Core media.'
    } else {
        Write-Host 'SQL Server Express Core media was not found locally; the installer will download it using the Download media option.'
    }
    Compress-Archive -LiteralPath $bundleFiles -DestinationPath "$staging.zip"
    $backup = "$staging-previous"
    if (Test-Path -LiteralPath $output) { Move-Item -LiteralPath $output -Destination $backup }
    if (Test-Path -LiteralPath "$output.zip") { Move-Item -LiteralPath "$output.zip" -Destination "$backup.zip" }
    try {
        Move-Item -LiteralPath $staging -Destination $output
        Move-Item -LiteralPath "$staging.zip" -Destination "$output.zip"
        if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
        if (Test-Path -LiteralPath "$backup.zip") { Remove-Item -LiteralPath "$backup.zip" -Force }
    }
    catch {
        if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Recurse -Force }
        if (Test-Path -LiteralPath "$output.zip") { Remove-Item -LiteralPath "$output.zip" -Force }
        if (Test-Path -LiteralPath $backup) { Move-Item -LiteralPath $backup -Destination $output }
        if (Test-Path -LiteralPath "$backup.zip") { Move-Item -LiteralPath "$backup.zip" -Destination "$output.zip" }
        throw
    }
    Write-Host "Installer bundle created at $output"
    Write-Host "Distribution archive created at $output.zip"
    Write-Host 'Extract the archive and run WindgrassBPA-Setup.exe on the target.'
}
catch {
    Write-Warning "The existing installer at '$output' was left unchanged. Build output remains at '$staging' for inspection."
    throw
}
