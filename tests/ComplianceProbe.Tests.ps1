$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Get-Content -LiteralPath (Join-Path $root 'WindgrassBPA.Discovery\PowerShell\ComplianceScript.cs') -Raw
$scriptText = [regex]::Match($source, '(?s)public const string Text = """\r?\n(.*?)\r?\n""";').Groups[1].Value
$tokens = $null; $parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { throw "Compliance script has parser errors: $($parseErrors -join '; ')" }
if (-not $source.Contains('-ArgumentList @($regValues, $services)')) { throw 'The remote probe must receive the two arrays separately.' }
$match = [regex]::Match($source, '(?s)\$regValues = @\(.+?\n\}\r?\n\$tools =')
if (-not $match.Success) { throw 'Could not find the compliance probe.' }
$fragment = $match.Value -replace '\r?\n\$tools =$', ''

function Get-Item {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -like '*WDigest') { throw 'Registry access denied' }
    $item = [pscustomobject]@{}
    $item | Add-Member -MemberType ScriptMethod -Name GetValue -Value { param($name, $default, $options) if ($name -eq 'RunAsPPL') { $null } else { 1 } }
    return $item
}
function Get-Service { param($Name, $ErrorAction) [pscustomobject]@{ Status = 'Stopped'; StartType = 'Disabled' } }
function Get-SmbServerConfiguration { param($ErrorAction) $null }
function auditpol.exe { }
function Get-CimInstance { param($ClassName, $ErrorAction) $null }
function Get-HotFix { param($ErrorAction) $null }

. ([scriptblock]::Create($fragment))
$arguments = @($regValues, $services)
if ($arguments.Count -ne 2 -or $arguments[0].Count -ne 17 -or $arguments[1].Count -ne 10) {
    throw 'Compliance remoting arguments are nested incorrectly.'
}
$rows = @(& $probe @arguments)
if (-not ($rows | Where-Object { $_.Key -like '*Netlogon*RequireSignOrSeal' -and $_.Value -eq '1' })) {
    throw 'Expected a separate registry result for Netlogon.'
}
if (-not ($rows | Where-Object { $_.Key -eq 'service:Spooler' -and $_.Value -eq 'Stopped/Disabled' })) {
    throw 'Expected a separate service result for Spooler.'
}
if (-not ($rows | Where-Object { $_.Key -like '*WDigest*UseLogonCredential' -and $_.Value -eq '<error>' -and $_.Note -like '*denied*' })) {
    throw 'Access-denied registry values must be reported as errors.'
}
if (-not ($rows | Where-Object { $_.Key -like '*Lsa*RunAsPPL' -and $_.Value -eq '<absent>' })) {
    throw 'A missing registry value must be reported as absent.'
}
Write-Host 'Passed compliance probe argument and evidence checks.'
