$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Get-Content -LiteralPath (Join-Path $root 'WindgrassBPA.Web\ToolInstallation.cs') -Raw
$match = [regex]::Match($source, '(?s)private const string Script = """\r?\n(.*?)\r?\n""";')
if (-not $match.Success) { throw 'The Windows feature script was not found.' }
$script:toolScript = [scriptblock]::Create($match.Groups[1].Value)
$script:productType = 1
$script:calls = @()
$script:restart = $false
$script:fail = $false
function Get-CimInstance { [CmdletBinding()] param($ClassName) [pscustomobject]@{ ProductType = $script:productType } }
function Get-WindowsCapability { [CmdletBinding()] param([switch]$Online, $Name) [pscustomobject]@{ State = 'NotPresent' } }
function Add-WindowsCapability {
    [CmdletBinding()] param([switch]$Online, $Name)
    $script:calls += $Name
    if ($script:fail) { throw 'Simulated Windows failure' }
    [pscustomobject]@{ RestartNeeded = $script:restart }
}
function Import-Module { [CmdletBinding()] param($Name) }
function Get-WindowsFeature { [CmdletBinding()] param($Name) [pscustomobject]@{ Installed = $false } }
function Install-WindowsFeature {
    [CmdletBinding()] param($Name, [switch]$IncludeManagementTools)
    $script:calls += $Name
    [pscustomobject]@{ Success = -not $script:fail; RestartNeeded = $(if ($script:restart) { 'Yes' } else { 'No' }) }
}
function Assert-Tools([string]$Tool, [string[]]$Expected) {
    $script:calls = @()
    $result = & $script:toolScript $Tool
    if (($script:calls -join ',') -ne ($Expected -join ',')) { throw "Unexpected features for $Tool`: $($script:calls -join ',')" }
    if ($script:restart -and $result -notmatch 'restart is required') { throw 'Restart requirement was not reported.' }
}
Assert-Tools 'GroupPolicy' @('Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0')
Assert-Tools 'ActiveDirectory' @('Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0')
$script:productType = 3
$script:restart = $true
Assert-Tools 'GroupPolicy' @('GPMC')
Assert-Tools 'ActiveDirectory' @('RSAT-AD-PowerShell', 'RSAT-ADDS-Tools')
$script:fail = $true
try { & $script:toolScript 'GroupPolicy'; throw 'Failure was not reported.' }
catch { if ($_.Exception.Message -notmatch 'Windows could not install') { throw } }
try { & $script:toolScript 'not-allowed'; throw 'Unsupported tool was accepted.' }
catch { if ($_.Exception.Message -notmatch 'Unsupported tool') { throw } }

$tokens = $null
$errors = $null
$installer = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'Install-WindgrassBPA.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer has PowerShell syntax errors.' }
$guard = $installer.Find({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-ProtectedToolParent'
}, $true)
if (-not $guard) { throw 'Protected directory validation is missing.' }
. ([scriptblock]::Create($guard.Extent.Text))
Assert-ProtectedToolParent ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles))
$unsafePath = Join-Path $env:TEMP ('WindgrassBPA-unsafe-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $unsafePath | Out-Null
    try { Assert-ProtectedToolParent $unsafePath; throw 'An unprotected directory was accepted.' }
    catch { if ($_.Exception.Message -notmatch 'untrusted owner|grants write access|reparse point') { throw } }
} finally {
    if (Test-Path -LiteralPath $unsafePath) { Remove-Item -LiteralPath $unsafePath -Force }
}
Write-Host 'Passed fixed Windows feature mappings, errors, restart reporting and protected parent checks.'
