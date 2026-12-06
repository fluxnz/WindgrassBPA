$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Add-Type -Path (Join-Path $root 'WindgrassBPA.Core\bin\Debug\net10.0\WindgrassBPA.Core.dll')
Add-Type -Path (Join-Path $root 'WindgrassBPA.Discovery\bin\Debug\net10.0\WindgrassBPA.Discovery.dll')
$field = [WindgrassBPA.Discovery.PowerShell.PowerShellDiscoveryExecutor].GetField('ReadOnlyScripts', [Reflection.BindingFlags]'NonPublic,Static')
$scriptText = $field.GetValue($null)[[WindgrassBPA.Discovery.PowerShell.PowerShellDiscoveryCommand]::LockedUserSources]
$errors = $null; $tokens = $null
[void][Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw "Invalid source search script: $($errors -join '; ')" }
$env:WindgrassBPA_DISCOVERY_DOMAIN = 'example.test'
$now = Get-Date
function Import-Module { param($Name) }
function Get-ADDomain { param($Identity) [pscustomobject]@{ PDCEmulator = 'pdc.example.test'; NetBIOSName='EXAMPLE'; DNSRoot='example.test' } }
function New-Event($time, $fields) {
    $nodes = foreach ($key in $fields.Keys) { '<Data Name="{0}">{1}</Data>' -f $key, $fields[$key] }
    $event = [pscustomobject]@{ TimeCreated = $time; Xml = '<Event><EventData>' + ($nodes -join '') + '</EventData></Event>' }
    $event | Add-Member ScriptMethod ToXml { $this.Xml }
    return $event
}
function Get-WinEvent {
    param($ComputerName, $FilterHashtable, $MaxEvents, $ErrorAction)
    if ($ComputerName -ne 'pdc.example.test' -or $FilterHashtable.LogName -ne 'Security' -or
        $MaxEvents -ne 10000 -or $FilterHashtable.StartTime -lt $now.AddHours(-48).AddMinutes(-1)) {
        throw 'Search must use the PDC Security log with a 48-hour window and event limit.'
    }
    if ($FilterHashtable.Id -eq 4740) {
        New-Event $now @{ TargetUserName='alice'; TargetDomainName='OTHER'; CallerComputerName='OTHER'; SourceNetworkAddress='192.0.2.99' }
        New-Event $now @{ TargetUserName='alice'; TargetDomainName='EXAMPLE'; CallerComputerName='PC1'; SourceNetworkAddress='192.0.2.1' }
        New-Event $now @{ TargetUserName='bob'; TargetDomainName='EXAMPLE'; CallerComputerName='PC2' }
        New-Event $now @{ TargetUserName='carol'; TargetDomainName='EXAMPLE'; CallerComputerName='PC3' }
    } elseif ($FilterHashtable.Id -eq 4625) {
        New-Event $now.AddMinutes(-1) @{ TargetUserName='bob'; TargetDomainName='OTHER'; WorkstationName='PC2'; IpAddress='192.0.2.99' }
        New-Event $now.AddMinutes(-2) @{ TargetUserName='bob'; TargetDomainName='EXAMPLE'; WorkstationName='PC2'; IpAddress='192.0.2.2' }
        New-Event $now.AddMinutes(-6) @{ TargetUserName='carol'; TargetDomainName='EXAMPLE'; WorkstationName='PC3'; IpAddress='192.0.2.3' }
    } else { throw 'Unexpected event ID.' }
}
$originalInput = [Console]::In
try {
    [Console]::SetIn([IO.StringReader]::new('["alice","bob","carol"]'))
    $results = @(& ([scriptblock]::Create($scriptText)) | ConvertFrom-Json)
} finally { [Console]::SetIn($originalInput) }
$alice = $results | Where-Object Name -eq 'alice'
$bob = $results | Where-Object Name -eq 'bob'
$carol = $results | Where-Object Name -eq 'carol'
if ($results.Count -ne 3 -or $alice.Source -notmatch '192\.0\.2\.1' -or
    $bob.Source -notmatch '192\.0\.2\.2.*not confirmed' -or $carol.Source -or $carol.Caller -ne 'PC3') {
    throw 'Direct source, safe correlation, or no-match handling failed.'
}
Write-Host 'Passed PDC lockout source event tests.'
