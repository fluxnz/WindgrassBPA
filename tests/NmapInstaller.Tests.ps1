$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$installer = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'Install-WindgrassBPA.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer has PowerShell syntax errors.' }
$stageFunction = $installer.Find({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-BundledNmapStage'
}, $true)
if (-not $stageFunction) { throw 'Bundled Nmap preparation function is missing.' }
. ([scriptblock]::Create($stageFunction.Extent.Text))

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('WindgrassBPA-nmap-test-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $temporary | Out-Null
    $work = Join-Path $temporary 'work'
    New-Item -ItemType Directory -Path $work | Out-Null
    try { Get-BundledNmapStage $temporary $work; throw 'Missing archive was accepted.' }
    catch { if ($_.Exception.Message -notmatch 'bundled Nmap archive is missing') { throw } }
    $fakeArchive = Join-Path $temporary 'nmap-7.993-custom.zip'
    Set-Content -LiteralPath $fakeArchive -Value 'not the expected archive'
    try { Get-BundledNmapStage $temporary $work; throw 'Tampered archive was accepted.' }
    catch { if ($_.Exception.Message -notmatch 'SHA-256 integrity') { throw } }
    if (Test-Path -LiteralPath (Join-Path $work 'nmap-extract')) { throw 'An unverified archive must not be extracted.' }
    if ($env:WindgrassBPA_TEST_NMAP_ARCHIVE) {
        Copy-Item -LiteralPath $env:WindgrassBPA_TEST_NMAP_ARCHIVE -Destination $fakeArchive -Force
        $stage = Get-BundledNmapStage $temporary $work
        $version = & (Join-Path $stage 'nmap.exe') --version 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or $version -notmatch 'Nmap version 7\.993') {
            throw "Bundled Nmap did not start: $version"
        }
        $help = & (Join-Path $stage 'nmap.exe') --script-help 'smb2-security-mode,smb2-time,ssl-cert,smb-vuln-ms17-010' 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -or $help -notmatch 'smb-vuln-ms17-010' -or $help -notmatch 'ssl-cert') {
            throw "Bundled Nmap scripts did not load: $help"
        }
    }
    Write-Host 'Passed bundled Nmap missing, integrity and extraction checks.'
}
finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
