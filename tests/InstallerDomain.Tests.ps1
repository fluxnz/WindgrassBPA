$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path -Parent $PSScriptRoot) 'Install-WindgrassBPA.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'The installer has PowerShell syntax errors.' }
$text = $ast.Extent.Text
$start = $text.IndexOf('$computer = Get-CimInstance Win32_ComputerSystem')
$end = $text.IndexOf('Write-Host "Domain membership verified:', $start)
$dependencies = $text.IndexOf("Write-Host 'Installing or checking dependencies")
if ($start -lt 0 -or $end -lt 0 -or $dependencies -lt $end) {
    throw 'The installer must check domain membership before installing dependencies.'
}
$check = [scriptblock]::Create($text.Substring($start, $end - $start))
function Test-Membership([bool]$joined, [string]$domain) {
    function Get-CimInstance { [pscustomobject]@{ PartOfDomain = $joined; Domain = $domain } }
    & $check
}
$rejected = $false
try { Test-Membership $false 'WORKGROUP' } catch {
    if ($_.Exception.Message -notmatch 'requires a domain-joined') { throw }
    $rejected = $true
}
if (-not $rejected) { throw 'A non-domain-joined machine was accepted.' }
$rejected = $false
try { Test-Membership $true '' } catch {
    if ($_.Exception.Message -notmatch 'requires a domain-joined') { throw }
    $rejected = $true
}
if (-not $rejected) { throw 'A machine with an unknown domain was accepted.' }
Test-Membership $true 'example.test'
Write-Host 'Passed early domain-membership installer checks.'
