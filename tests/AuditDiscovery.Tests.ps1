$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$assembly = [Reflection.Assembly]::LoadFrom((Join-Path $root 'WindgrassBPA.Discovery\bin\Debug\net10.0\WindgrassBPA.Discovery.dll'))
$flags = [Reflection.BindingFlags]'Public,NonPublic,Static'
$type = $assembly.GetType('WindgrassBPA.Discovery.PowerShell.ExtendedScripts', $true)
$script = $type.GetField('DomainControllerEventLogs', $flags).GetValue($null)
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($script, [ref]$null, [ref]$errors)
if ($errors.Count) { throw "Audit script failed to parse: $($errors -join '; ')" }

function Import-Module { param($Name, $ErrorAction) }
function Get-ADDomain { param($Identity) [pscustomobject]@{ DistinguishedName = 'DC=example,DC=test'; DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' } } }
function Get-ADDomainController { param($Filter, $Server) [pscustomobject]@{ HostName = 'dc.example.test' } }
function Get-ADGroup {
    param($Identity, $Server, $Properties, $ErrorAction)
    if ($Identity -ne 'Watched') { throw 'Group not found' }
    [pscustomobject]@{ SID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3-1234' } }
}
function New-TestEvent($id, $time, $record, $fields) {
    $nodes = foreach ($key in $fields.Keys) {
        '<Data Name="{0}">{1}</Data>' -f $key, [Security.SecurityElement]::Escape([string]$fields[$key])
    }
    $event = [pscustomobject]@{ Id = $id; TimeCreated = $time; RecordId = $record; Xml = "<Event><EventData>$($nodes -join '')</EventData></Event>" }
    $event | Add-Member ScriptMethod ToXml { $this.Xml }
    return $event
}
$time = Get-Date
$script:lock = New-TestEvent 4740 $time 10 @{ TargetUserName='alice'; TargetDomainName='EXAMPLE'; CallerComputerName='WS1' }
$script:failure = New-TestEvent 4625 $time.AddMinutes(-1) 11 @{ TargetUserName='alice'; TargetDomainName='EXAMPLE'; WorkstationName='WS1'; IpAddress='192.0.2.15' }
$script:otherFailure = New-TestEvent 4625 $time.AddSeconds(-10) 12 @{ TargetUserName='alice'; TargetDomainName='OTHER'; WorkstationName='WS1'; IpAddress='192.0.2.99' }
$script:privileged = New-TestEvent 4756 $time 13 @{ TargetUserName='Schema Admins'; TargetDomainName='EXAMPLE'; TargetSid='S-1-5-21-1-2-3-518'; MemberName='CN=Alice,DC=example,DC=test'; MemberSid='S-1-5-21-1-2-3-1000'; SubjectDomainName='EXAMPLE'; SubjectUserName='dan'; SubjectUserSid='S-1-5-21-1-2-3-1001' }
$script:custom = New-TestEvent 4729 $time 14 @{ TargetUserName='Watched'; TargetSid='S-1-5-21-1-2-3-1234'; MemberName='CN=Bob'; SubjectUserName='dan' }
$script:ordinary = New-TestEvent 4728 $time 15 @{ TargetUserName='Ordinary'; TargetSid='S-1-5-21-1-2-3-9999' }
function Get-WinEvent {
    param($ComputerName, $FilterHashtable, $MaxEvents, $ErrorAction)
    if ($FilterHashtable.Id -contains 4740) { return @($script:lock, $script:privileged, $script:custom, $script:ordinary) }
    if ($FilterHashtable.Id -contains 4625) { return @($script:otherFailure, $script:failure) }
}
$oldDomain = $env:WindgrassBPA_DISCOVERY_DOMAIN
$oldGroups = $env:WindgrassBPA_SENSITIVE_GROUPS
try {
    $env:WindgrassBPA_DISCOVERY_DOMAIN = 'example.test'
    $env:WindgrassBPA_SENSITIVE_GROUPS = '["Watched"]'
    $items = @(& ([scriptblock]::Create($script)) | ForEach-Object { $_ | ConvertFrom-Json })
    $lockout = $items | Where-Object Type -eq 'Account lockout 4740'
    if ($null -eq $lockout -or $lockout.Detail -notmatch 'caller computer=WS1' -or
        $lockout.Detail -notmatch 'possible related 4625 source IP=192\.0\.2\.15' -or $lockout.Detail -match '192\.0\.2\.99') {
        throw "Lockout correlation failed: $($lockout.Detail)"
    }
    $groups = @($items | Where-Object Type -like 'Sensitive group member*')
    if ($groups.Count -ne 2 -or -not ($groups.Detail -match 'actor=EXAMPLE\\dan') -or
        -not ($groups.Type -match 'removed 4729') -or ($items.Name -match 'Ordinary')) {
        throw 'Sensitive group audit filtering or details failed.'
    }
    Write-Host 'Passed lockout source correlation and sensitive-group audit checks.'
}
finally {
    $env:WindgrassBPA_DISCOVERY_DOMAIN = $oldDomain
    $env:WindgrassBPA_SENSITIVE_GROUPS = $oldGroups
}
