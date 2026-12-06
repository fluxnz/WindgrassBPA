namespace WindgrassBPA.Discovery.PowerShell;

// Extended read-only collection. These scripts only run when the discovery service uses a privileged domain account
// and the administrator enabled extended checks. They use read-only queries (CIM, event log reads, dcdiag, repadmin,
// SYSVOL file reads); nothing is created, changed or deleted.
internal static class ExtendedScripts
{
    private const string Prelude = """
$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop
$domain = $env:WindgrassBPA_DISCOVERY_DOMAIN
function Emit($n, $t, $d, $r) { if ([string]::IsNullOrWhiteSpace([string]$n)) { return }; [pscustomobject]@{ Name = [string]$n; Type = [string]$t; Detail = [string]$d; Related = [string]$r } | ConvertTo-Json -Compress -Depth 3 }
function Clip($s, $n = 600) { $s = [string]$s; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
$dn = (Get-ADDomain -Identity $domain).DistinguishedName
$dcs = @(Get-ADDomainController -Filter * -Server $domain)

""";

    public const string OrganizationalUnits = """
$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop
$domain = $env:WindgrassBPA_DISCOVERY_DOMAIN
$dn = (Get-ADDomain -Identity $domain).DistinguishedName
Get-ADOrganizationalUnit -Filter * -Server $domain -ResultPageSize 500 -ResultSetSize $null | ForEach-Object {
    $parent = ($_.DistinguishedName -replace '^[^,]+,', ''); if ($parent -eq $dn) { $parent = '' }
    [pscustomobject]@{ Name = $_.DistinguishedName; Type = 'Organizational Unit'; Detail = [string]$_.Name; Related = $parent } | ConvertTo-Json -Compress -Depth 3
}
""";

    public static readonly string DomainControllerDiagnostics = Prelude + """
foreach ($role in @(
    @('Schema master', (Get-ADForest -Server $domain).SchemaMaster), @('Domain naming master', (Get-ADForest -Server $domain).DomainNamingMaster),
    @('PDC emulator', (Get-ADDomain -Identity $domain).PDCEmulator), @('RID master', (Get-ADDomain -Identity $domain).RIDMaster),
    @('Infrastructure master', (Get-ADDomain -Identity $domain).InfrastructureMaster))) {
    Emit $role[0] 'FSMO role' $role[1] $role[1]
}
foreach ($dc in $dcs) {
    Emit $dc.HostName 'Domain controller' ("Site=$($dc.Site); OS=$($dc.OperatingSystem); GlobalCatalog=$($dc.IsGlobalCatalog); ReadOnly=$($dc.IsReadOnly)") $dc.HostName
}
try {
    $csv = @(& repadmin.exe /showrepl * /csv 2>&1 | ForEach-Object { [string]$_ })
    if ($csv.Count -gt 1 -and $csv[0] -match 'showrepl_COLUMNS') {
        $csv | ConvertFrom-Csv | ForEach-Object {
            $failures = 0; [void][int]::TryParse([string]$_.'Number of Failures', [ref]$failures)
            $type = if ($failures -gt 0) { 'Replication failure' } else { 'Replication link' }
            Emit ("$($_.'Destination DSA') <- $($_.'Source DSA')") $type ("NC=$($_.'Naming Context'); failures=$failures; last success=$($_.'Last Success Time'); last failure=$($_.'Last Failure Time'); status=$($_.'Last Failure Status')") $_.'Destination DSA'
        }
    } elseif (-not (@($csv | Where-Object { $_.Trim() }).Count)) { Emit 'repadmin' 'Replication link' 'No replication partners reported (single domain controller or none configured).' '' }
    else { Emit 'repadmin' 'Collection gap' (Clip ($csv -join ' ')) '' }
} catch { Emit 'repadmin' 'Collection gap' $_.Exception.Message '' }
foreach ($dc in $dcs) {
    try {
        $job = Start-Job -ScriptBlock { param($server) & dcdiag.exe "/s:$server" 2>&1 | ForEach-Object { [string]$_ } } -ArgumentList $dc.HostName
        if (-not (Wait-Job $job -Timeout 600)) { Stop-Job $job; Remove-Job $job -Force; Emit "$($dc.HostName): dcdiag" 'Collection gap' 'dcdiag did not finish within 10 minutes.' $dc.HostName; continue }
        $lines = @(Receive-Job $job); Remove-Job $job -Force
        $passed = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '\b(passed|failed) test (\S+)') {
                $result = $Matches[1]; $test = $Matches[2]
                if ($result -eq 'passed') { if (-not $passed.Contains($test)) { $passed.Add($test) }; continue }
                Emit "$($dc.HostName): $test" 'dcdiag failed' (Clip (($lines[[Math]::Max(0, $i - 10)..$i] | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ' | ') 900) $dc.HostName
            }
        }
        Emit "$($dc.HostName): dcdiag" 'dcdiag passed' ("$($passed.Count) tests passed: $($passed -join ', ')") $dc.HostName
    } catch { Emit "$($dc.HostName): dcdiag" 'Collection gap' $_.Exception.Message $dc.HostName }
}
""";

    public static readonly string DomainControllerEventLogs = Prelude + """
$since = (Get-Date).AddDays(-7)
$sensitiveSids = @{}
$domainSid = (Get-ADDomain -Identity $domain).DomainSID.Value
foreach ($sid in @("$domainSid-512", "$domainSid-518", "$domainSid-519",
    'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')) {
    $sensitiveSids[$sid] = $true
}
if ($env:WindgrassBPA_SENSITIVE_GROUPS) {
    foreach ($identity in @(ConvertFrom-Json $env:WindgrassBPA_SENSITIVE_GROUPS)) {
        try {
            $group = Get-ADGroup -Identity $identity -Server $domain -Properties SID -ErrorAction Stop
            $sensitiveSids[[string]$group.SID.Value] = $true
        } catch { Emit "Sensitive group | $identity" 'Collection gap' ("Could not resolve configured group: $($_.Exception.Message)") '' }
    }
}
function EventFields($event) {
    $fields = @{}
    ([xml]$event.ToXml()).Event.EventData.Data | ForEach-Object {
        if ($_.Name) { $fields[[string]$_.Name] = [string]$_.'#text' }
    }
    return $fields
}
$queries = @(
    @{ Log = 'Directory Service'; Filter = @{ LogName = 'Directory Service'; Level = 1, 2; StartTime = $since }; Label = 'Directory Service error' },
    @{ Log = 'DNS Server'; Filter = @{ LogName = 'DNS Server'; Level = 1, 2; StartTime = $since }; Label = 'DNS Server error' },
    @{ Log = 'DFS Replication'; Filter = @{ LogName = 'DFS Replication'; Level = 1, 2; StartTime = $since }; Label = 'DFS Replication error' },
    @{ Log = 'System'; Filter = @{ LogName = 'System'; Level = 1, 2; StartTime = $since; ProviderName = 'Microsoft-Windows-Time-Service', 'NETLOGON', 'Microsoft-Windows-GroupPolicy', 'Kerberos-Key-Distribution-Center' }; Label = 'System error' },
    @{ Log = 'Security'; Filter = @{ LogName = 'Security'; Id = 1102, 4719; StartTime = $since }; Label = 'Security audit event' })
foreach ($dc in $dcs) {
    foreach ($q in $queries) {
        try {
            $events = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable $q.Filter -MaxEvents 500 -ErrorAction Stop)
            $events | Group-Object ProviderName, Id | ForEach-Object {
                $first = $_.Group[0]
                Emit "$($dc.HostName) | $($q.Log) | $($first.Id)" $q.Label ("count=$($_.Count) (7 days); latest=$($first.TimeCreated.ToString('s')); source=$($first.ProviderName); message=$(Clip ($first.Message -replace '\s+', ' ') 400)") $dc.HostName
            }
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Emit "$($dc.HostName) | $($q.Log)" 'Collection gap' $_.Exception.Message $dc.HostName }
        }
    }
    try {
        $audit = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName = 'Security'; Id = 4740, 4728, 4729, 4732, 4733, 4756, 4757; StartTime = $since } -MaxEvents 500 -ErrorAction Stop)
        if ($audit.Count -eq 500) { Emit "$($dc.HostName) | Security" 'Collection gap' 'Audit events are limited to the newest 500 lockout and group-change events per controller over seven days.' $dc.HostName }
        $failures = @()
        if (@($audit | Where-Object Id -eq 4740).Count) {
            try {
                $failures = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop)
                if ($failures.Count -eq 5000) { Emit "$($dc.HostName) | Security 4625" 'Collection gap' 'Only the newest 5000 failed-logon events were searched for possible lockout sources.' $dc.HostName }
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Emit "$($dc.HostName) | Security 4625" 'Collection gap' $_.Exception.Message $dc.HostName }
            }
        }
        $failureFields = @($failures | ForEach-Object { [pscustomobject]@{ Event = $_; Fields = EventFields $_ } })
        foreach ($event in $audit) {
            $fields = EventFields $event
            $time = $event.TimeCreated.ToString('s')
            if ($event.Id -eq 4740) {
                $account = $fields['TargetUserName']
                $caller = $fields['CallerComputerName']
                $ip = $fields['IpAddress']
                if (-not $ip) { $ip = $fields['SourceNetworkAddress'] }
                $detail = "Account=$($fields['TargetDomainName'])\$account; account SID=$($fields['TargetSid']); caller computer=$caller; source IP=$(if ($ip) { $ip } else { 'not present in event 4740' }); actor=$($fields['SubjectDomainName'])\$($fields['SubjectUserName']); actor SID=$($fields['SubjectUserSid']); logon ID=$($fields['SubjectLogonId']); time=$time; event record=$($event.RecordId)"
                if ($caller -and $caller -ne '-' -and $account) {
                    $match = $failureFields | Where-Object {
                        $_.Fields['TargetUserName'] -ieq $account -and
                        $fields['TargetDomainName'] -and $_.Fields['TargetDomainName'] -ieq $fields['TargetDomainName'] -and
                        $_.Fields['WorkstationName'] -ieq $caller -and
                        $_.Event.TimeCreated -le $event.TimeCreated -and
                        $_.Event.TimeCreated -ge $event.TimeCreated.AddMinutes(-5) -and
                        $_.Fields['IpAddress'] -and $_.Fields['IpAddress'] -ne '-'
                    } | Select-Object -First 1
                    if ($match) { $detail += "; possible related 4625 source IP=$($match.Fields['IpAddress']) at $($match.Event.TimeCreated.ToString('s')) (same account and workstation; not confirmed cause)" }
                }
                if ($event.Message) { $detail += "`n`n$($event.Message)" }
                Emit "$($dc.HostName) | $time | $account" 'Account lockout 4740' $detail $dc.HostName
            } elseif ($sensitiveSids.ContainsKey([string]$fields['TargetSid'])) {
                $detail = "Group=$($fields['TargetDomainName'])\$($fields['TargetUserName']); group SID=$($fields['TargetSid']); member=$($fields['MemberName']); member SID=$($fields['MemberSid']); actor=$($fields['SubjectDomainName'])\$($fields['SubjectUserName']); actor SID=$($fields['SubjectUserSid']); logon ID=$($fields['SubjectLogonId']); time=$time; event record=$($event.RecordId)"
                if ($event.Message) { $detail += "`n`n$($event.Message)" }
                $action = if ($event.Id -in 4728, 4732, 4756) { 'added' } else { 'removed' }
                Emit "$($dc.HostName) | $time | $($fields['TargetUserName'])" "Sensitive group member $action $($event.Id)" $detail $dc.HostName
            }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Emit "$($dc.HostName) | Security audit" 'Collection gap' $_.Exception.Message $dc.HostName }
    }
}
""";

    public static readonly string DnsServerSettings = Prelude + """
foreach ($dc in $dcs) {
    try {
        $isLocal = $dc.HostName -ieq [System.Net.Dns]::GetHostEntry('').HostName
        $cim = if ($isLocal) { New-CimSession -ErrorAction Stop } else { New-CimSession -ComputerName $dc.HostName -ErrorAction Stop }
        try {
            $server = Get-CimInstance -CimSession $cim -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Server -ErrorAction Stop
            Emit "$($dc.HostName) | server settings" 'DNS server setting' ("Forwarders=$(@($server.Forwarders) -join ','); RecursionDisabled=$($server.NoRecursion); ScavengingIntervalHours=$($server.ScavengingInterval); BindSecondaries=$($server.BindSecondaries); LogLevel=$($server.LogLevel); EventLogLevel=$($server.EventLogLevel); Version=$($server.Version)") $dc.HostName
            Get-CimInstance -CimSession $cim -Namespace 'root\MicrosoftDNS' -ClassName MicrosoftDNS_Zone -ErrorAction Stop | ForEach-Object {
                $update = switch ([int]$_.AllowUpdate) { 0 { 'None' } 1 { 'Nonsecure and secure' } 2 { 'Secure only' } default { [string]$_.AllowUpdate } }
                Emit "$($dc.HostName) | $($_.Name)" 'DNS zone' ("DynamicUpdate=$update; Aging=$($_.Aging); DsIntegrated=$($_.DsIntegrated); Reverse=$($_.Reverse); Paused=$($_.Paused); ZoneType=$($_.ZoneType)") $dc.HostName
            }
        } finally { Remove-CimSession $cim }
    } catch { Emit "$($dc.HostName) | DNS" 'Collection gap' $_.Exception.Message $dc.HostName }
}
""";

    public static readonly string GroupPolicyAnalysis = Prelude + ToolScripts.GroupPolicyImport + """
$hasGpModule = $false
try { Import-WindgrassGroupPolicy; $hasGpModule = $true }
catch { Emit 'GroupPolicy module' 'Collection gap' ("The GroupPolicy PowerShell module could not be loaded on the discovery host: $($_.Exception.Message). Only SYSVOL-based checks were performed.") '' }
$gpos = @(Get-ADObject -Server $domain -SearchBase "CN=Policies,CN=System,$dn" -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, gPCFileSysPath, flags, versionNumber, whenChanged)
$linked = @{}
Get-ADObject -Server $domain -LDAPFilter '(gPLink=*)' -SearchBase $dn -Properties gPLink | ForEach-Object {
    foreach ($m in [regex]::Matches([string]$_.gPLink, '\{([0-9A-Fa-f-]{36})\}')) { $k = $m.Groups[1].Value.ToUpper(); if (-not $linked.ContainsKey($k)) { $linked[$k] = @() }; $linked[$k] += $_.DistinguishedName }
}
$settings = @{}
function Add-Setting($key, $value, $gpo) { if (-not $settings.ContainsKey($key)) { $settings[$key] = @() }; $settings[$key] += [pscustomobject]@{ Gpo = $gpo; Value = [string]$value } }
foreach ($gpo in $gpos) {
    $guid = ($gpo.Name -replace '[{}]', '').ToUpper()
    $name = if ($gpo.displayName) { $gpo.displayName } else { $gpo.Name }
    $links = @($linked[$guid])
    $disabled = switch ([int]$gpo.flags) { 3 { 'all settings disabled' } 1 { 'user settings disabled' } 2 { 'computer settings disabled' } default { 'enabled' } }
    Emit $name 'GPO summary' ("status=$disabled; links=$($links.Count); version=$($gpo.versionNumber); changed=$($gpo.whenChanged.ToString('s'))") $gpo.DistinguishedName
    if ($links.Count -eq 0) { Emit $name 'GPO unlinked' 'The policy is not linked to any container.' $gpo.DistinguishedName }
    if ([int]$gpo.flags -eq 3) { Emit $name 'GPO fully disabled' 'Both computer and user settings are disabled.' $gpo.DistinguishedName }
    if ([int]$gpo.versionNumber -eq 0) { Emit $name 'GPO empty' 'The policy has never been edited (version 0).' $gpo.DistinguishedName }
    $path = [string]$gpo.gPCFileSysPath
    if (-not $path) { continue }
    try {
        $inf = Join-Path $path 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        if (Test-Path -LiteralPath $inf) {
            $section = ''
            foreach ($line in (Get-Content -LiteralPath $inf -ErrorAction Stop)) {
                $l = $line.Trim(); if (-not $l -or $l.StartsWith(';')) { continue }
                if ($l -match '^\[(.+)\]$') { $section = $Matches[1]; continue }
                if ($l -notmatch '^(.+?)\s*=\s*(.*)$') { continue }
                $key = $Matches[1].Trim(); $value = $Matches[2].Trim()
                if ($section -in 'System Access', 'Registry Values', 'Privilege Rights', 'Kerberos Policy', 'Event Audit') { Add-Setting "$section | $key" $value $name }
                $risk = $null
                switch -Regex ("$section|$key") {
                    '^System Access\|MinimumPasswordLength$' { if ([int]$value -lt 12) { $risk = "Minimum password length is $value (best practice is 12 or more)." } }
                    '^System Access\|PasswordComplexity$' { if ($value -eq '0') { $risk = 'Password complexity is disabled.' } }
                    '^System Access\|ClearTextPassword$' { if ($value -eq '1') { $risk = 'Passwords are stored with reversible encryption.' } }
                    '^System Access\|LockoutBadCount$' { if ($value -eq '0') { $risk = 'Account lockout is disabled.' } }
                    'LmCompatibilityLevel$' { if ([int]($value -split ',')[-1] -lt 5) { $risk = "LAN Manager authentication level is $(($value -split ',')[-1]) (5 recommended)." } }
                    'RequireSecuritySignature$' { if (($value -split ',')[-1] -eq '0') { $risk = 'SMB/LDAP signing is not required.' } }
                    'NoLMHash$' { if (($value -split ',')[-1] -eq '0') { $risk = 'LM password hashes are stored.' } }
                    'RestrictAnonymous$' { if (($value -split ',')[-1] -eq '0') { $risk = 'Anonymous enumeration is not restricted.' } }
                    'EnableLUA$' { if (($value -split ',')[-1] -eq '0') { $risk = 'User Account Control is disabled.' } }
                    '^Privilege Rights\|(SeDebugPrivilege|SeTcbPrivilege|SeBackupPrivilege|SeRestorePrivilege|SeTakeOwnershipPrivilege|SeLoadDriverPrivilege)$' { if ($value -match '\*S-1-1-0|\*S-1-5-32-545|\*S-1-5-11') { $risk = "$key is granted to a broad group ($value)." } }
                    '^Privilege Rights\|(SeNetworkLogonRight|SeRemoteInteractiveLogonRight)$' { if ($value -match '\*S-1-1-0|\*S-1-5-32-545') { $risk = "$key is granted to Everyone or Users." } }
                }
                if ($risk) { Emit "$name | $key" 'GPO risky value' $risk $gpo.DistinguishedName }
            }
        }
        $pref = Join-Path $path 'Machine\Preferences'
        $userPref = Join-Path $path 'User\Preferences'
        foreach ($root in @($pref, $userPref)) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            Get-ChildItem -LiteralPath $root -Recurse -Filter *.xml -ErrorAction SilentlyContinue | ForEach-Object {
                if (Select-String -LiteralPath $_.FullName -Pattern 'cpassword="[^"]+"' -Quiet) { Emit "$name | $($_.Name)" 'GPO password in preferences' 'A Group Policy Preferences file stores a cpassword, which anyone in the domain can decrypt (MS14-025).' $gpo.DistinguishedName }
            }
        }
    } catch { Emit "$name | SYSVOL" 'Collection gap' $_.Exception.Message $gpo.DistinguishedName }
    if ($hasGpModule) {
        try {
            [xml]$report = Get-GPOReport -Guid $guid -Domain $domain -ReportType Xml -ErrorAction Stop
            foreach ($policy in $report.SelectNodes("//*[local-name()='Policy']")) {
                $pn = ($policy.SelectSingleNode("*[local-name()='Name']")).InnerText
                if (-not $pn) { continue }
                $state = ($policy.SelectSingleNode("*[local-name()='State']")).InnerText
                $cat = ($policy.SelectSingleNode("*[local-name()='Category']")).InnerText
                $vals = @($policy.SelectNodes(".//*[local-name()='Value']") | ForEach-Object { $_.InnerText }) -join ','
                Add-Setting "Policy | $cat | $pn" "$state $vals".Trim() $name
            }
        } catch { Emit "$name | report" 'Collection gap' $_.Exception.Message $gpo.DistinguishedName }
    }
}
foreach ($key in $settings.Keys) {
    $entries = @($settings[$key]); $owners = @($entries | Select-Object -ExpandProperty Gpo -Unique)
    if ($owners.Count -lt 2) { continue }
    $values = @($entries | Select-Object -ExpandProperty Value -Unique)
    $detail = ($entries | ForEach-Object { "$($_.Gpo)=$($_.Value)" }) -join '; '
    if ($values.Count -gt 1) { Emit $key 'GPO conflicting setting' (Clip $detail 1500) ($owners -join '; ') } else { Emit $key 'GPO duplicate setting' (Clip $detail 1500) ($owners -join '; ') }
}
""";
}
