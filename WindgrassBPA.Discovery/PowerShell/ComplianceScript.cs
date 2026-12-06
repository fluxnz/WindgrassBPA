namespace WindgrassBPA.Discovery.PowerShell;

// Read-only evidence collection. Only Get-*/query operations run on domain controllers; nothing is changed.
internal static class ComplianceScript
{
    public const string Text = """
$ErrorActionPreference = 'Continue'; $PSNativeCommandUseErrorActionPreference = $false
Import-Module ActiveDirectory -ErrorAction Stop
$domainName = $env:WindgrassBPA_DISCOVERY_DOMAIN
$out = New-Object System.Collections.Generic.List[object]
function Add-Evidence($key, $target, $value, $note) {
    $out.Add([pscustomobject]@{ Name = [string]$key; Type = [string]$target; Detail = [string]$value; Related = [string]$note })
}
$policy = Get-ADDefaultDomainPasswordPolicy -Server $domainName
Add-Evidence 'domain:MinPasswordLength' 'Domain' $policy.MinPasswordLength ''
Add-Evidence 'domain:PasswordHistoryCount' 'Domain' $policy.PasswordHistoryCount ''
Add-Evidence 'domain:MaxPasswordAgeDays' 'Domain' ([int]$policy.MaxPasswordAge.TotalDays) ''
Add-Evidence 'domain:MinPasswordAgeDays' 'Domain' ([int]$policy.MinPasswordAge.TotalDays) ''
Add-Evidence 'domain:ComplexityEnabled' 'Domain' $policy.ComplexityEnabled ''
Add-Evidence 'domain:ReversibleEncryptionEnabled' 'Domain' $policy.ReversibleEncryptionEnabled ''
Add-Evidence 'domain:LockoutThreshold' 'Domain' $policy.LockoutThreshold ''
Add-Evidence 'domain:LockoutDurationMinutes' 'Domain' ([int]$policy.LockoutDuration.TotalMinutes) ''
Add-Evidence 'domain:LockoutObservationMinutes' 'Domain' ([int]$policy.LockoutObservationWindow.TotalMinutes) ''
try {
    $recycle = @(Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -Server $domainName)
    Add-Evidence 'domain:RecycleBinEnabled' 'Domain' ($recycle.Count -gt 0 -and $recycle[0].EnabledScopes.Count -gt 0) ''
} catch { Add-Evidence 'domain:RecycleBinEnabled' 'Domain' '<error>' $_.Exception.Message }
try {
    $admins = @(Get-ADGroupMember -Identity 'Domain Admins' -Server $domainName -Recursive)
    Add-Evidence 'domain:DomainAdminsCount' 'Domain' $admins.Count ''
    $schema = @(Get-ADGroupMember -Identity 'Schema Admins' -Server $domainName -Recursive)
    Add-Evidence 'domain:SchemaAdminsCount' 'Domain' $schema.Count ''
} catch { Add-Evidence 'domain:DomainAdminsCount' 'Domain' '<error>' $_.Exception.Message }
try {
    $krb = Get-ADUser -Identity krbtgt -Server $domainName -Properties PasswordLastSet
    Add-Evidence 'domain:KrbtgtPasswordAgeDays' 'Domain' ([int]((Get-Date) - $krb.PasswordLastSet).TotalDays) ''
} catch { Add-Evidence 'domain:KrbtgtPasswordAgeDays' 'Domain' '<error>' $_.Exception.Message }
try {
    $count = 0
    Get-ADObject -Server $domainName -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))' `
        -Properties userAccountControl,msDS-AllowedToDelegateTo,msDS-AllowedToActOnBehalfOfOtherIdentity -ResultPageSize 500 -ResultSetSize $null -ErrorAction Stop |
        ForEach-Object {
            $count++
            if ($count -le 100) {
                $kinds = @()
                if (([int]$_.userAccountControl -band 524288) -ne 0) { $kinds += 'unconstrained' }
                if ($_.'msDS-AllowedToDelegateTo') { $kinds += 'constrained: ' + ($_.'msDS-AllowedToDelegateTo' -join ', ') }
                if ($_.'msDS-AllowedToActOnBehalfOfOtherIdentity') { $kinds += 'resource-based constrained delegation configured' }
                Add-Evidence 'delegation:object' 'Domain' "$($_.DistinguishedName): $($kinds -join '; ')" ''
            }
        }
    Add-Evidence 'delegation:count' 'Domain' $count 'First 100 objects shown.'
} catch { Add-Evidence 'delegation:count' 'Domain' '<error>' $_.Exception.Message }

$regValues = @(
    @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters','LDAPServerIntegrity'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters','LdapEnforceChannelBinding'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','EnableSecuritySignature'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters','RequireSecuritySignature'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','RequireSignOrSeal'),
    @('HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters','FullSecureChannelProtection'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','LmCompatibilityLevel'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','NoLMHash'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymous'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RestrictAnonymousSAM'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa','RunAsPPL'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp','UserAuthentication'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System','EnableLUA'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server','Enabled'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server','Enabled'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest','UseLogonCredential')
)
$services = @('Spooler','RemoteRegistry','W32Time','NTDS','DNS','Netlogon','DFSR','Kdc','SNMP','TlntSvr')
$probe = {
    param($regValues, $services)
    $result = New-Object System.Collections.Generic.List[object]
    foreach ($entry in $regValues) {
        $value = $null
        $note = ''
        try {
            $key = Get-Item -LiteralPath $entry[0] -ErrorAction Stop
            $value = $key.GetValue($entry[1], $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } catch [System.Management.Automation.ItemNotFoundException] { }
        catch { $value = '<error>'; $note = $_.Exception.Message }
        $result.Add(@{ Key = "reg:$($entry[0].Replace('HKLM:\',''))!$($entry[1])"; Value = $(if ($null -eq $value) { '<absent>' } else { [string]$value }); Note = $note })
    }
    foreach ($name in $services) {
        $value = '<absent>'; $note = ''
        try { $svc = Get-Service -Name $name -ErrorAction Stop; $value = [string]$svc.Status + '/' + [string]$svc.StartType }
        catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { $value = '<error>'; $note = $_.Exception.Message } }
        $result.Add(@{ Key = "service:$name"; Value = $value; Note = $note })
    }
    $smb = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    if ($smb) {
        $result.Add(@{ Key = 'smb:EnableSMB1Protocol'; Value = [string]$smb.EnableSMB1Protocol })
        $result.Add(@{ Key = 'smb:EncryptData'; Value = [string]$smb.EncryptData })
        $result.Add(@{ Key = 'smb:RequireSecuritySignature'; Value = [string]$smb.RequireSecuritySignature })
    }
    $audit = & auditpol.exe /get /category:* /r 2>$null | ConvertFrom-Csv
    foreach ($row in $audit) { $result.Add(@{ Key = "audit:$($row.Subcategory)"; Value = [string]$row.'Inclusion Setting' }) }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    if ($os) { $result.Add(@{ Key = 'os:Caption'; Value = [string]$os.Caption }); $result.Add(@{ Key = 'os:Build'; Value = [string]$os.BuildNumber }) }
    $hotfix = Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hotfix -and $hotfix.InstalledOn) { $result.Add(@{ Key = 'os:DaysSinceLastHotfix'; Value = [string][int]((Get-Date) - $hotfix.InstalledOn).TotalDays }) }
    $result
}
$tools = $env:WindgrassBPA_TOOLS_DIR
$nmap = $null
if ($tools) {
    $candidate = Join-Path $tools 'nmap\nmap.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $nmap = $candidate }
}
$ports = 21,23,25,53,80,88,135,139,389,443,445,464,636,3268,3269,3389,5985,5986
foreach ($dc in @(Get-ADDomainController -Filter * -Server $domainName)) {
    $hostName = [string]$dc.HostName
    Add-Evidence 'collection:target' $hostName 'DC' ''
    try {
        $rows = Invoke-Command -ComputerName $hostName -ScriptBlock $probe -ArgumentList @($regValues, $services) -ErrorAction Stop
        foreach ($row in $rows) { Add-Evidence $row.Key $hostName $row.Value $row.Note }
    } catch { Add-Evidence 'collection:remote' $hostName '<error>' $_.Exception.Message }
    $portStates = @{}; $usedNmap = $false
    if ($nmap) {
        # Connect scan limited to a fixed port list; no scripts, no exploits. An incomplete run falls back to the TCP check.
        $raw = & $nmap -Pn -sT -n -p ($ports -join ',') $hostName 2>$null | Out-String
        if ($LASTEXITCODE -eq 0 -and $raw -match 'Nmap done:.*1 host up') {
            foreach ($match in [regex]::Matches($raw, '(?m)^(\d+)/tcp\s+(open|closed)\b')) {
                $portStates[[int]$match.Groups[1].Value] = $match.Groups[2].Value
            }
            if ($raw -match '(?m)^Not shown: (\d+) closed tcp ports?\b' -and [int]$Matches[1] -eq ($ports.Count - $portStates.Count)) {
                foreach ($port in $ports) { if (-not $portStates.ContainsKey($port)) { $portStates[$port] = 'closed' } }
            }
            $usedNmap = $true
            Add-Evidence 'scanner:engine' $hostName 'nmap' $nmap
        }
    }
    if (-not $usedNmap) {
        foreach ($port in $ports) {
            $client = New-Object System.Net.Sockets.TcpClient
            try { if ($client.ConnectAsync($hostName, $port).Wait(1500)) { $portStates[$port] = 'open' } }
            catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -is [System.Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                    $portStates[$port] = 'closed'
                }
            } finally { $client.Dispose() }
        }
        $reason = if ($nmap) { 'Bundled Nmap did not complete successfully.' } else { 'Bundled Nmap executable is missing.' }
        Add-Evidence 'scanner:engine' $hostName 'tcp-connect' $reason
    }
    foreach ($port in $ports) {
        $state = if ($portStates.ContainsKey($port)) { $portStates[$port] } else { '<error>' }
        Add-Evidence "port:$port" $hostName $state $(if ($state -eq '<error>') { 'Port state was not confirmed (filtered, timed out, or omitted).' } else { '' })
    }
}
# Per-item conversion avoids Windows PowerShell 5.1 failing on a large generic list.
'[' + ((@($out.ToArray()) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 3 }) -join ',') + ']'
""";
}
