$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Add-Type -Path (Join-Path $root 'WindgrassBPA.Core\bin\Debug\net10.0\WindgrassBPA.Core.dll')
Add-Type -Path (Join-Path $root 'WindgrassBPA.Discovery\bin\Debug\net10.0\WindgrassBPA.Discovery.dll')
$executor = [WindgrassBPA.Discovery.PowerShell.PowerShellDiscoveryExecutor]
$field = $executor.GetField('ReadOnlyScripts', [Reflection.BindingFlags]'NonPublic,Static')
$scripts = $field.GetValue($null)
$env:WindgrassBPA_DISCOVERY_DOMAIN = 'example.test'
$script:empty = $false

function Import-Module { param($Name) }
function Get-ADDomain { param($Identity) [pscustomobject]@{ DistinguishedName = 'DC=example,DC=test'; PDCEmulator = 'pdc.example.test' } }
function Search-ADAccount {
    param([switch]$LockedOut, [switch]$UsersOnly, $Server, $ResultPageSize, $ResultSetSize)
    if (-not $LockedOut -or -not $UsersOnly -or $Server -ne 'pdc.example.test') { throw 'Locked account query must target the PDC emulator.' }
    if (-not $script:empty) { [pscustomobject]@{ SamAccountName = 'locked-user'; Name = 'Locked User'; DistinguishedName = 'CN=Locked User,DC=example,DC=test' } }
}
function Get-ADObject {
    param($Server, $SearchBase, $LDAPFilter, $Properties)
    if ($script:empty) { return }
    if ($LDAPFilter -eq '(objectClass=groupPolicyContainer)') {
        [pscustomobject]@{ displayName = 'Default Policy'; gPCFileSysPath = '\\example.test\sysvol'; DistinguishedName = 'CN=policy,DC=example,DC=test' }
    } else {
        [pscustomobject]@{ Name = 'example.test'; DistinguishedName = 'DC=example.test,DC=DomainDnsZones,DC=example,DC=test' }
    }
}
function Get-ADReplicationSite {
    param($Filter, $Server)
    if (-not $script:empty) { [pscustomobject]@{ Name = 'Headquarters'; DistinguishedName = 'CN=Headquarters,CN=Sites' } }
}
function Get-ADReplicationSubnet {
    param($Filter, $Server, $Properties)
    if (-not $script:empty) { [pscustomobject]@{ Name = '10.0.0.0/24'; DistinguishedName = 'CN=10.0.0.0/24'; Site = 'CN=Headquarters,CN=Sites' } }
}
function Get-ADDomainController {
    param($Filter, $Server)
    if (-not $script:empty) { [pscustomobject]@{ HostName = 'dc.example.test'; IPv4Address = '10.0.0.1'; Site = 'Headquarters' } }
}
function Get-ADGroup {
    param($Filter, $Server, $Properties)
    if (-not $script:empty) {
        [pscustomobject]@{ SamAccountName = 'Readers'; DistinguishedName = 'CN=Readers,DC=example,DC=test'; member = @('CN=Alice,DC=example,DC=test', 'CN=Bob,DC=example,DC=test') }
    }
}

$expectations = @{
    GroupPolicy = @('Default Policy')
    Dns = @('example.test')
    SitesAndSubnets = @('Headquarters', '10.0.0.0/24')
    DomainControllers = @('dc.example.test')
    Relationships = @('CN=Alice,DC=example,DC=test', 'CN=Bob,DC=example,DC=test')
    LockedUsers = @('locked-user')
}
foreach ($name in $expectations.Keys) {
    $module = [WindgrassBPA.Discovery.PowerShell.PowerShellDiscoveryCommand]::$name
    $scriptText = $scripts[$module]
    $parseErrors = $null
    $tokens = $null
    [void][Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw "$name contains invalid PowerShell: $($parseErrors -join '; ')" }
    foreach ($isEmpty in @($false, $true)) {
        $script:empty = $isEmpty
        $json = & ([scriptblock]::Create($scriptText))
        if (-not $json.StartsWith('[')) { throw "$name did not return a JSON array." }
        $items = @(ConvertFrom-Json -InputObject $json)
        if ($isEmpty) {
            if ($items.Count -ne 0) { throw "$name did not return an empty array." }
        } else {
            if ($items.Count -ne $expectations[$name].Count) { throw "$name returned an unexpected number of items." }
            foreach ($expected in $expectations[$name]) {
                if (-not ($items | Where-Object { $_.Name -eq $expected -and $_.Type })) {
                    throw "$name did not return the expected item $expected."
                }

            }
        }
    }
    Write-Host "Passed $name populated and empty result tests."
}

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('WindgrassBPA-replication-test-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $temporary | Out-Null
    $script:repadmin = Join-Path $temporary 'repadmin.ps1'
    $script:dcdiag = Join-Path $temporary 'dcdiag.ps1'
    Set-Content -LiteralPath $script:repadmin -Value 'if ($args -contains "/csv") { "CSV diagnostic" } else { "Text diagnostic" }; $global:LASTEXITCODE = 234'
    Set-Content -LiteralPath $script:dcdiag -Value '"Replication test passed"; $global:LASTEXITCODE = 0'
    function Get-Command {
        param($Name, $ErrorAction)
        if ($Name -eq 'repadmin.exe') { return [pscustomobject]@{ Source = $script:repadmin } }
        if ($Name -eq 'dcdiag.exe') { return [pscustomobject]@{ Source = $script:dcdiag } }
        Microsoft.PowerShell.Core\Get-Command @PSBoundParameters
    }
    $script:empty = $false
    $replication = & ([scriptblock]::Create($scripts[[WindgrassBPA.Discovery.PowerShell.PowerShellDiscoveryCommand]::Replication])) | ConvertFrom-Json
    $repadminResult = $replication | Where-Object Type -eq 'repadmin /showrepl'
    if ($repadminResult.Detail -notmatch 'CSV diagnostic' -or $repadminResult.Detail -notmatch 'Text diagnostic' -or
        $repadminResult.Related -notmatch '234.*collection incomplete.*not proof') {
        throw 'Repadmin failure must retain CSV and text diagnostics and avoid treating error 234 as confirmed replication failure.'
    }
    Write-Host 'Passed repadmin incomplete-output fallback checks.'
}
finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
}
