using System.Diagnostics;
using System.Text;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.Logging;
using WindgrassBPA.Core.Validation;

namespace WindgrassBPA.Discovery.PowerShell;

public sealed class PowerShellDiscoveryExecutor(ILogger<PowerShellDiscoveryExecutor> logger) : IReadOnlyPowerShellDiscoveryExecutor
{
    private const int MaximumOutputCharacters = 8 * 1024 * 1024;
    private readonly string executablePath = ResolveExecutablePath();
    private const string ScopePrelude =
        "$bases = @(); if ($env:WindgrassBPA_DISCOVERY_SEARCHBASES) { foreach ($x in (ConvertFrom-Json $env:WindgrassBPA_DISCOVERY_SEARCHBASES)) { $bases += [string]$x } }; $searchScope = if ($env:WindgrassBPA_DISCOVERY_SEARCHSCOPE -eq 'OneLevel') { 'OneLevel' } else { 'Subtree' }; " +
        "if ($bases.Count -eq 0) { $bases = @($null) }; ";
    private static readonly IReadOnlyDictionary<PowerShellDiscoveryCommand, string> StreamingScripts =
        new Dictionary<PowerShellDiscoveryCommand, string>
        {
            [PowerShellDiscoveryCommand.Users] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " + ScopePrelude +
                "foreach ($b in $bases) { $scope = @{}; if ($b) { $scope.SearchBase = $b; $scope.SearchScope = $searchScope }; Get-ADUser -Filter * @scope -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID,Enabled,LastLogonDate,PasswordNeverExpires,UserPrincipalName,DisplayName,DistinguishedName,ObjectGUID,c,physicalDeliveryOfficeName | " +
                "Select-Object ObjectGUID,@{N='SID';E={$_.SID.Value}},SamAccountName,UserPrincipalName,DisplayName,DistinguishedName,Enabled,LastLogonDate,PasswordNeverExpires," +
                "@{N='Country';E={$_.c}},@{N='Office';E={$_.physicalDeliveryOfficeName}} | " +
                "ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 3 } }",
            [PowerShellDiscoveryCommand.Computers] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " + ScopePrelude +
                "foreach ($b in $bases) { $scope = @{}; if ($b) { $scope.SearchBase = $b; $scope.SearchScope = $searchScope }; Get-ADComputer -Filter * @scope -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID,Enabled,LastLogonDate,DNSHostName,OperatingSystem,DistinguishedName,ObjectGUID | " +
                "Select-Object ObjectGUID,@{N='SID';E={$_.SID.Value}},SamAccountName,DistinguishedName,DNSHostName,OperatingSystem,Enabled,LastLogonDate | " +
                "ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 3 } }",
            [PowerShellDiscoveryCommand.Groups] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " + ScopePrelude +
                "foreach ($b in $bases) { $scope = @{}; if ($b) { $scope.SearchBase = $b; $scope.SearchScope = $searchScope }; Get-ADGroup -Filter * @scope -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID,Description,DistinguishedName,ObjectGUID | " +
                "Select-Object ObjectGUID,@{N='SID';E={$_.SID.Value}},SamAccountName,DistinguishedName,Description | " +
                "ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 3 } }",
            [PowerShellDiscoveryCommand.Relationships] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "Get-ADGroup -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null -Properties member | " +
                "ForEach-Object { $group = $_; foreach ($member in $group.member) { " +
                "[pscustomobject]@{Name=$member;Type='Direct group membership';Detail=$group.SamAccountName;Related=$group.DistinguishedName} | ConvertTo-Json -Compress -Depth 3 } }",
            [PowerShellDiscoveryCommand.Compliance] = ComplianceScript.Text,
            [PowerShellDiscoveryCommand.OrganizationalUnits] = ExtendedScripts.OrganizationalUnits,
            [PowerShellDiscoveryCommand.DomainControllerDiagnostics] = ExtendedScripts.DomainControllerDiagnostics,
            [PowerShellDiscoveryCommand.DomainControllerEventLogs] = ExtendedScripts.DomainControllerEventLogs,
            [PowerShellDiscoveryCommand.DnsServerSettings] = ExtendedScripts.DnsServerSettings,
            [PowerShellDiscoveryCommand.GroupPolicyAnalysis] = ExtendedScripts.GroupPolicyAnalysis,
            [PowerShellDiscoveryCommand.ServicePrincipalNames] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -LDAPFilter '(servicePrincipalName=*)' " +
                "-ResultPageSize 500 -ResultSetSize $null -Properties servicePrincipalName,sAMAccountName | " +
                "ForEach-Object { $object = $_; foreach ($spn in $object.servicePrincipalName) { " +
                "[pscustomobject]@{Name=$spn;Type=[string]$object.ObjectClass;Detail=$object.sAMAccountName;Related=$object.DistinguishedName} | ConvertTo-Json -Compress -Depth 3 } }",
            [PowerShellDiscoveryCommand.GroupPolicy] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$dn = (Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN).DistinguishedName; " +
                "Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -SearchBase \"CN=Policies,CN=System,$dn\" " +
                "-LDAPFilter '(objectClass=groupPolicyContainer)' -ResultPageSize 500 -ResultSetSize $null -Properties displayName,gPCFileSysPath,whenChanged | " +
                "ForEach-Object { [pscustomobject]@{Name=[string]$_.displayName;Type='Group Policy';Detail=\"$($_.gPCFileSysPath)`nAD object modified: $($_.whenChanged)\";Related=$_.DistinguishedName} | ConvertTo-Json -Compress -Depth 3 }",
            [PowerShellDiscoveryCommand.Dns] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$dn = (Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN).DistinguishedName; " +
                "Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -SearchBase \"DC=DomainDnsZones,$dn\" " +
                "-LDAPFilter '(|(objectClass=dnsZone)(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE))))' -ResultPageSize 500 -ResultSetSize $null -Properties name,whenChanged | " +
                "ForEach-Object { $detail = \"$($_.DistinguishedName)`nAD object modified: $($_.whenChanged)\"; $record = if ($_.ObjectClass -eq 'dnsZone') { [pscustomobject]@{Name=$_.Name;Type='AD-integrated zone';Detail=$detail;Related=$null} } " +
                "else { [pscustomobject]@{Name=$_.Name;Type='DNS node';Detail=$detail;Related=($_.DistinguishedName -replace '^[^,]+,','' -replace ',CN=MicrosoftDNS,DC=DomainDnsZones,.*$','' -replace ',DC=DomainDnsZones,.*$','' -replace '^DC=','')} }; $record | ConvertTo-Json -Compress -Depth 3 }"
        };

    private static readonly IReadOnlyDictionary<PowerShellDiscoveryCommand, string> ReadOnlyScripts =
        new Dictionary<PowerShellDiscoveryCommand, string>
        {
            [PowerShellDiscoveryCommand.ToolAvailability] = ToolScripts.Availability,
            [PowerShellDiscoveryCommand.LockedUserSources] = LockedUserSourceScript.Text,
            [PowerShellDiscoveryCommand.Domain] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN | " +
                "Select-Object DNSRoot, @{Name='DomainSID';Expression={$_.DomainSID.Value}}, Forest | ConvertTo-Json -Compress",
            [PowerShellDiscoveryCommand.Users] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADUser -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID, Enabled, LastLogonDate, PasswordNeverExpires, UserPrincipalName, " +
                "DisplayName, DistinguishedName, ObjectGUID | Select-Object ObjectGUID, @{Name='SID';Expression={$_.SID.Value}}, " +
                "SamAccountName, UserPrincipalName, DisplayName, DistinguishedName, Enabled, " +
                "LastLogonDate, PasswordNeverExpires); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.LockedUsers] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$pdc = (Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN).PDCEmulator; " +
                "$items = @(Search-ADAccount -LockedOut -UsersOnly -Server $pdc -ResultPageSize 500 -ResultSetSize $null | " +
                "Select-Object @{N='Name';E={$_.SamAccountName}},@{N='Type';E={'Locked user'}},@{N='Detail';E={$_.Name}},@{N='Related';E={$_.DistinguishedName}}); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Computers] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADComputer -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID, Enabled, LastLogonDate, PasswordLastSet, DNSHostName, OperatingSystem, " +
                "DistinguishedName, ObjectGUID | Select-Object ObjectGUID, @{Name='SID';Expression={$_.SID.Value}}, SamAccountName, " +
                "DistinguishedName, DNSHostName, OperatingSystem, Enabled, LastLogonDate, PasswordLastSet); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Groups] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADGroup -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -ResultPageSize 500 -ResultSetSize $null " +
                "-Properties SID, Description, GroupCategory, GroupScope, ManagedBy, DistinguishedName, " +
                "ObjectGUID | Select-Object ObjectGUID, @{Name='SID';Expression={$_.SID.Value}}, SamAccountName, Name, DistinguishedName, " +
                "Description, GroupCategory, GroupScope, ManagedBy); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.GroupPolicy] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$dn = (Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN).DistinguishedName; " +
                "$items = @(Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -SearchBase \"CN=Policies,CN=System,$dn\" " +
                "-LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName,gPCFileSysPath,flags | " +
                "Select-Object @{N='Name';E={$_.displayName}},@{N='Type';E={'Group Policy'}},@{N='Detail';E={$_.gPCFileSysPath}},@{N='Related';E={$_.DistinguishedName}}); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Dns] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$dn = (Get-ADDomain -Identity $env:WindgrassBPA_DISCOVERY_DOMAIN).DistinguishedName; " +
                "$items = @(Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -SearchBase \"DC=DomainDnsZones,$dn\" " +
                "-LDAPFilter '(objectClass=dnsZone)' -Properties name | " +
                "Select-Object @{N='Name';E={$_.Name}},@{N='Type';E={'AD-integrated zone'}},@{N='Detail';E={$_.DistinguishedName}},@{N='Related';E={$null}}); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.SitesAndSubnets] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$sites = @(Get-ADReplicationSite -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN | " +
                "Select-Object @{N='Name';E={$_.Name}},@{N='Type';E={'Site'}},@{N='Detail';E={$_.DistinguishedName}},@{N='Related';E={$null}}); " +
                "$subnets = @(Get-ADReplicationSubnet -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -Properties Site | " +
                "Select-Object @{N='Name';E={$_.Name}},@{N='Type';E={'Subnet'}},@{N='Detail';E={$_.DistinguishedName}},@{N='Related';E={[string]$_.Site}}); " +
                "$items = @($sites) + @($subnets); ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.DomainControllers] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADDomainController -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN | " +
                "Select-Object @{N='Name';E={$_.HostName}},@{N='Type';E={'Domain controller'}}," +
                "@{N='Detail';E={\"IP: $($_.IPv4Address)`nOS: $($_.OperatingSystem) $($_.OperatingSystemVersion)`nFSMO: $(if ($_.OperationMasterRoles) { $_.OperationMasterRoles -join ', ' } else { 'None' })`nGlobal catalog: $($_.IsGlobalCatalog); RODC: $($_.IsReadOnly)\"}}," +
                "@{N='Related';E={$_.Site}}); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Replication] =
                "$ErrorActionPreference = 'Stop'; $PSNativeCommandUseErrorActionPreference = $false; " +
                "Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$repadmin = (Get-Command repadmin.exe -ErrorAction Stop).Source; " +
                "$dcdiag = (Get-Command dcdiag.exe -ErrorAction Stop).Source; " +
                "$controllers = @(Get-ADDomainController -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN); " +
                "$items = @(foreach ($dc in $controllers) { " +
                "$hostName = [string]$dc.HostName; " +
                "$csv = (& $repadmin /showrepl $hostName /csv 2>&1 | Out-String); $code = $LASTEXITCODE; $result = $csv; " +
                "if ($code -ne 0 -or [string]::IsNullOrWhiteSpace($result)) { " +
                "$text = (& $repadmin /showrepl $hostName 2>&1 | Out-String); $textCode = $LASTEXITCODE; " +
                "$result = \"CSV exit code: $code`n$csv`nText exit code: $textCode`n$text\"; $code = $textCode }; " +
                "if ([string]::IsNullOrWhiteSpace($result)) { $result = if ($code -eq 0) { 'No inbound replication partners reported.' } else { 'repadmin returned no details.' } }; " +
                "$status = if ($code -eq 234) { 'Exit code: 234 (more data available; collection incomplete, not proof of a replication failure)' } else { \"Exit code: $code\" }; " +
                "[pscustomobject]@{Name=$hostName;Type='repadmin /showrepl';Detail=$result;Related=$status}; " +
                "$result = (& $dcdiag \"/s:$hostName\" /test:Replications 2>&1 | Out-String); $code = $LASTEXITCODE; " +
                "[pscustomobject]@{Name=$hostName;Type='dcdiag Replications';Detail=$result;Related=\"Exit code: $code\"} }); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Compliance] = ComplianceScript.Text,
            [PowerShellDiscoveryCommand.OrganizationalUnits] = ExtendedScripts.OrganizationalUnits,
            [PowerShellDiscoveryCommand.DomainControllerDiagnostics] = ExtendedScripts.DomainControllerDiagnostics,
            [PowerShellDiscoveryCommand.DomainControllerEventLogs] = ExtendedScripts.DomainControllerEventLogs,
            [PowerShellDiscoveryCommand.DnsServerSettings] = ExtendedScripts.DnsServerSettings,
            [PowerShellDiscoveryCommand.GroupPolicyAnalysis] = ExtendedScripts.GroupPolicyAnalysis,
            [PowerShellDiscoveryCommand.ServicePrincipalNames] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADObject -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -LDAPFilter '(servicePrincipalName=*)' " +
                "-ResultPageSize 500 -ResultSetSize $null -Properties servicePrincipalName,sAMAccountName | " +
                "ForEach-Object { $object = $_; foreach ($spn in $object.servicePrincipalName) { " +
                "[pscustomobject]@{Name=$spn;Type=[string]$object.ObjectClass;Detail=$object.sAMAccountName;Related=$object.DistinguishedName} } }); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3",
            [PowerShellDiscoveryCommand.Relationships] =
                "$ErrorActionPreference = 'Stop'; Import-Module ActiveDirectory -ErrorAction Stop; " +
                "$items = @(Get-ADGroup -Filter * -Server $env:WindgrassBPA_DISCOVERY_DOMAIN -Properties member | " +
                "ForEach-Object { $group = $_; foreach ($member in $group.member) { " +
                "[pscustomobject]@{Name=$member;Type='Direct group membership';Detail=$group.SamAccountName;Related=$group.DistinguishedName} } }); " +
                "ConvertTo-Json -InputObject $items -Compress -Depth 3"
        };

    public async Task<string> ExecuteAsync(
        PowerShellDiscoveryCommand command,
        string domainName,
        CancellationToken cancellationToken)
    {
        if (!ReadOnlyScripts.TryGetValue(command, out var script))
        {
            throw new ArgumentOutOfRangeException(nameof(command), command, "Unsupported discovery command.");
        }

        if (!DnsDomainName.IsValid(domainName))
        {
            throw new ArgumentException("A valid DNS domain name is required.", nameof(domainName));
        }

        var lockedAccounts = command == PowerShellDiscoveryCommand.LockedUserSources
            ? DiscoveryRunContext.GetLockedAccounts() ?? throw new InvalidOperationException("The locked-account source search has no account list.")
            : null;
        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = command == PowerShellDiscoveryCommand.LockedUserSources,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add("-NoLogo");
        startInfo.ArgumentList.Add("-NoProfile");
        startInfo.ArgumentList.Add("-NonInteractive");
        startInfo.ArgumentList.Add("-Command");
        startInfo.ArgumentList.Add(IsolateDiagnostics(ToolScripts.ModulePath + script));
        startInfo.Environment["WindgrassBPA_DISCOVERY_DOMAIN"] = domainName;
        startInfo.Environment["WindgrassBPA_TOOLS_DIR"] = Path.Combine(AppContext.BaseDirectory, "tools");
            DiscoveryRunContext.Apply(startInfo.Environment);

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException("Could not start the PowerShell discovery process.");
        }

        var standardOutputTask = ReadLimitedAsync(process.StandardOutput);
        var standardErrorTask = ReadLimitedAsync(process.StandardError);

        try
        {
            if (lockedAccounts is not null)
            {
                await process.StandardInput.WriteAsync(System.Text.Json.JsonSerializer.Serialize(lockedAccounts).AsMemory(), cancellationToken);
                process.StandardInput.Close();
            }
            await process.WaitForExitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }

            await Task.WhenAll(standardOutputTask, standardErrorTask);
            throw;
        }
        catch (IOException)
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await Task.WhenAll(standardOutputTask, standardErrorTask);
            throw;
        }

        var standardOutput = await standardOutputTask;
        var standardError = await standardErrorTask;
        if (standardOutput.ExceededLimit || standardError.ExceededLimit)
        {
            throw new InvalidOperationException(
                $"PowerShell discovery output exceeded the {MaximumOutputCharacters} character limit.");
        }

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"PowerShell discovery command '{command}' exited with code {process.ExitCode}: " +
                standardError.Content);
        }

        if (!string.IsNullOrWhiteSpace(standardError.Content))
            logger.LogWarning("PowerShell discovery command {Command} reported: {Diagnostic}", command, standardError.Content.Trim());
        return standardOutput.Content;
    }

    public async IAsyncEnumerable<string> ExecuteItemsAsync(PowerShellDiscoveryCommand command, string domainName,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        if (!StreamingScripts.TryGetValue(command, out var script))
            throw new ArgumentOutOfRangeException(nameof(command), command, "Unsupported streaming discovery command.");
        if (!DnsDomainName.IsValid(domainName))
            throw new ArgumentException("A valid DNS domain name is required.", nameof(domainName));
        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", IsolateDiagnostics(ToolScripts.ModulePath + script) })
            startInfo.ArgumentList.Add(argument);
        startInfo.Environment["WindgrassBPA_DISCOVERY_DOMAIN"] = domainName;
        startInfo.Environment["WindgrassBPA_TOOLS_DIR"] = Path.Combine(AppContext.BaseDirectory, "tools");
            DiscoveryRunContext.Apply(startInfo.Environment);
        using var process = new Process { StartInfo = startInfo };
        if (!process.Start()) throw new InvalidOperationException("Could not start the PowerShell discovery process.");
        var errors = ReadLimitedAsync(process.StandardError);
        try
        {
            while (await process.StandardOutput.ReadLineAsync(cancellationToken) is { } line)
            {
                if (line.Length > MaximumOutputCharacters)
                    throw new InvalidOperationException("An individual discovery record exceeded the output limit.");
                if (!string.IsNullOrWhiteSpace(line)) yield return line;
            }
            await process.WaitForExitAsync(cancellationToken);
            var error = await errors;
            if (error.ExceededLimit) throw new InvalidOperationException("PowerShell discovery errors exceeded the output limit.");
            if (process.ExitCode != 0)
                throw new InvalidOperationException($"PowerShell discovery command '{command}' exited with code {process.ExitCode}: {error.Content}");
            if (!string.IsNullOrWhiteSpace(error.Content))
                logger.LogWarning("PowerShell discovery command {Command} reported: {Diagnostic}", command, error.Content.Trim());
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
            await errors;
        }
    }

    private static string IsolateDiagnostics(string script) =>
        "& {\n" + script + "\n} 3>&1 4>&1 5>&1 6>&1 | ForEach-Object { " +
        "if ($_ -is [System.Management.Automation.InformationalRecord] -or $_ -is [System.Management.Automation.InformationRecord]) " +
        "{ [Console]::Error.WriteLine($_.ToString()) } else { $_ } }";

    private static async Task<LimitedOutput> ReadLimitedAsync(StreamReader reader)
    {
        var builder = new StringBuilder();
        var buffer = new char[4096];
        var exceededLimit = false;
        int charactersRead;

        while ((charactersRead = await reader.ReadAsync(buffer.AsMemory())) > 0)
        {
            var remainingCapacity = MaximumOutputCharacters - builder.Length;
            if (charactersRead > remainingCapacity)
            {
                exceededLimit = true;
                if (remainingCapacity > 0)
                {
                    builder.Append(buffer, 0, remainingCapacity);
                }
            }
            else
            {
                builder.Append(buffer, 0, charactersRead);
            }
        }

        return new LimitedOutput(builder.ToString(), exceededLimit);
    }

    private static string ResolveExecutablePath()
    {
        var configuredPath = Environment.GetEnvironmentVariable("WindgrassBPA_PWSH_PATH");
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            if (!File.Exists(configuredPath))
            {
                throw new InvalidOperationException(
                    "WindgrassBPA_PWSH_PATH does not point to an existing PowerShell executable.");
            }

            return configuredPath;
        }

        var standardPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "PowerShell",
            "7",
            "pwsh.exe");
        return File.Exists(standardPath) ? standardPath : "pwsh.exe";
    }

    private sealed record LimitedOutput(string Content, bool ExceededLimit);
}
