$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ('WindgrassBPA-Monitor-Test-' + [guid]::NewGuid().ToString('N'))
$install = Join-Path $root 'site'
$bundle = Join-Path $root 'bundle'
$script:startupValue = $null
$script:descriptionSet = $false
try {
    New-Item -ItemType Directory -Path (Join-Path $install 'worker'), (Join-Path $bundle 'monitor') -Force | Out-Null
    foreach ($path in @(
        (Join-Path $install 'worker\WindgrassBPA.Worker.exe'),
        (Join-Path $install 'WindgrassBPA.Web.dll'),
        (Join-Path $install 'web.config'),
        (Join-Path $bundle 'monitor\WindgrassBPA-Monitor.exe')
    )) { Set-Content -LiteralPath $path -Value 'test' }
    $script:fakeService = [pscustomobject]@{ PathName = '"' + (Join-Path $install 'worker\WindgrassBPA.Worker.exe') + '"' }
    function Get-CimInstance { param($ClassName, $Filter) return $script:fakeService }
    function Get-ItemProperty { param($LiteralPath, $Name, $ErrorAction) return $null }
    function New-ItemProperty {
        param($LiteralPath, $Name, $Value, $PropertyType)
        if ($Name -ne 'WindgrassBPAServiceMonitor' -or $PropertyType -ne 'String') { throw 'Unexpected startup entry.' }
        $script:startupValue = $Value
    }
    function sc.exe {
        param($command, $name, $description)
        if ($command -ne 'description' -or $name -ne 'WindgrassBPADiscovery' -or -not $description) {
            throw 'Unexpected service-control command.'
        }
        $script:descriptionSet = $true
        $global:LASTEXITCODE = 0
    }
    $source = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'Install-WindgrassBPA-Monitor.ps1') -Raw
    $source = $source -replace '(?m)^#requires -RunAsAdministrator\s*', ''
    $source = $source.Replace('$PSScriptRoot', "'" + $bundle.Replace("'", "''") + "'")
    $setup = [scriptblock]::Create($source)
    & $setup -InstallPath $install
    $expected = '"' + (Join-Path $install 'monitor\WindgrassBPA-Monitor.exe') + '"'
    if (-not $script:descriptionSet -or $script:startupValue -ne $expected -or
        -not (Test-Path -LiteralPath (Join-Path $install 'monitor\WindgrassBPA-Monitor.exe'))) {
        throw 'Monitor setup did not copy the executable, describe the service and register startup.'
    }
    $rejected = $false
    try { & $setup -InstallPath $install } catch {
        if ($_.Exception.Message -notmatch 'already exists') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'Monitor setup overwrote an existing installation.' }
    Write-Host 'Passed existing-install monitor setup and overwrite protection.'
}
finally {
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}
