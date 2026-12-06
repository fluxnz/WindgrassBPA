namespace WindgrassBPA.Discovery.PowerShell;

internal static class LockedUserSourceScript
{
    public const string Text = """
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -ErrorAction Stop
$domain = Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN
$pending = @{}
foreach ($account in @(ConvertFrom-Json ([Console]::In.ReadToEnd()))) { $pending[[string]$account] = $true }
$locks = @{}
$sources = @{}
$since = (Get-Date).AddHours(-48)
function Fields($event) {
    $values = @{}
    ([xml]$event.ToXml()).Event.EventData.Data | ForEach-Object {
        if ($_.Name) { $values[[string]$_.Name] = [string]$_.'#text' }
    }
    return $values
}
function Present($value) { return $value -and $value -ne '-' -and $value -ne '::1' -and $value -ne '127.0.0.1' }
function ReadEvents($id) {
    try { Get-WinEvent -ComputerName $domain.PDCEmulator -FilterHashtable @{ LogName='Security'; Id=$id; StartTime=$since } -MaxEvents 10000 -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
}
$lockCount = 0
foreach ($event in (ReadEvents 4740)) {
    $lockCount++
    $f = Fields $event
    $name = $f['TargetUserName']
    if (-not $name -or -not $pending.ContainsKey($name) -or $locks.ContainsKey($name)) { continue }
    if ($f['TargetDomainName'] -and $f['TargetDomainName'] -ne '-' -and
        $f['TargetDomainName'] -ine $domain.NetBIOSName -and $f['TargetDomainName'] -ine $domain.DNSRoot) { continue }
    $locks[$name] = @{ Fields=$f; Time=$event.TimeCreated }
    $ip = $f['IpAddress']; if (-not (Present $ip)) { $ip = $f['SourceNetworkAddress'] }
    if (Present $ip) { $sources[$name] = "Event 4740 source IP: $ip; caller: $($f['CallerComputerName']); time: $($event.TimeCreated.ToString('s'))" }
}
$failureCount = 0
if (@($locks.Keys | Where-Object { -not $sources.ContainsKey($_) }).Count) {
    foreach ($event in (ReadEvents 4625)) {
        $failureCount++
        $f = Fields $event
        $name = $f['TargetUserName']
        if (-not $name -or -not $locks.ContainsKey($name) -or $sources.ContainsKey($name)) { continue }
        $lock = $locks[$name]; $lf = $lock.Fields
        if ((Present $lf['CallerComputerName']) -and (Present $f['IpAddress']) -and
            $lf['TargetDomainName'] -and $f['TargetDomainName'] -ieq $lf['TargetDomainName'] -and
            $f['WorkstationName'] -ieq $lf['CallerComputerName'] -and
            $event.TimeCreated -le $lock.Time -and $event.TimeCreated -ge $lock.Time.AddMinutes(-5)) {
            $sources[$name] = "Possible related 4625 source IP: $($f['IpAddress']); workstation: $($f['WorkstationName']); time: $($event.TimeCreated.ToString('s')) (not confirmed cause)"
        }
    }
}
$gap = if ($lockCount -ge 10000 -or $failureCount -ge 10000) { 'Event search reached the 10,000-event limit; older events may be missing.' } else { $null }
$items = @(foreach ($name in $pending.Keys) {
    $caller = if ($locks.ContainsKey($name)) { $locks[$name].Fields['CallerComputerName'] } else { $null }
    [pscustomobject]@{ Name=$name; Source=$sources[$name]; Caller=$(if (Present $caller) { $caller } else { $null }); Gap=$gap }
})
ConvertTo-Json -InputObject $items -Compress -Depth 4
""";
}
