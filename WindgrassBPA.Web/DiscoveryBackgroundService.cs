using System.Text.Json;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed class DiscoveryBackgroundService(
    IServiceScopeFactory scopeFactory,
    IReadOnlyPowerShellDiscoveryExecutor executor,
    ILogger<DiscoveryBackgroundService> logger) : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        logger.LogInformation("Read-only discovery job processor started.");
        await MarkInterruptedScansAsync(stoppingToken);
        try { await RecordWorkerIdentityAsync(stoppingToken); }
        catch (Exception exception) when (exception is not OperationCanceledException) { logger.LogWarning(exception, "Could not record the discovery service identity."); }

        var nextOuCheck = DateTimeOffset.MinValue;
        var nextToolsCheck = DateTimeOffset.MinValue;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (DateTimeOffset.UtcNow >= nextToolsCheck)
                {
                    nextToolsCheck = DateTimeOffset.UtcNow.AddMinutes(1);
                    await RefreshToolsAsync(stoppingToken);
                }
                if (!await ProcessNextAsync(stoppingToken))
                {
                    if (DateTimeOffset.UtcNow >= nextOuCheck)
                    {
                        nextOuCheck = DateTimeOffset.UtcNow.AddMinutes(10);
                        await EnsureOrganizationalUnitsAsync(stoppingToken);
                    }
                    await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Discovery job processor iteration failed.");
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
        }
    }

    private async Task RefreshToolsAsync(CancellationToken token)
    {
        using var scope = scopeFactory.CreateScope();
        var domainName = (await scope.ServiceProvider.GetRequiredService<DomainConfiguration>().GetAsync(token))
            ?.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(domainName)) return;
        var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var domain = await database.Domains.SingleOrDefaultAsync(d => d.DnsRoot == domainName, token);
        if (domain is null)
        {
            domain = new Domain { DnsRoot = domainName };
            database.Domains.Add(domain);
            await database.SaveChangesAsync(token);
        }
        await CollectModuleAsync(database, domain.Id, domainName, PowerShellDiscoveryCommand.ToolAvailability, token);
    }

    // The OU list is needed to define the scan scope before any scan has run, so it is discovered on its own.
    private async Task EnsureOrganizationalUnitsAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var scope = scopeFactory.CreateScope();
            if (scope.ServiceProvider.GetRequiredService<DiscoveryReadiness>().GetUnavailableReason() is not null) return;
            var configured = await scope.ServiceProvider.GetRequiredService<DomainConfiguration>().GetAsync(cancellationToken);
            var domainName = configured?.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrEmpty(domainName)) return;
            var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
            var domain = await database.Domains.SingleOrDefaultAsync(item => item.DnsRoot == domainName, cancellationToken);
            if (domain is null)
            {
                domain = new Domain { DnsRoot = domainName };
                database.Domains.Add(domain);
                await database.SaveChangesAsync(cancellationToken);
            }
            var module = PowerShellDiscoveryCommand.OrganizationalUnits;
            var snapshot = await database.DiscoveryModuleSnapshots.AsNoTracking()
                .SingleOrDefaultAsync(item => item.DomainId == domain.Id && item.Module == module.ToString(), cancellationToken);
            if (snapshot?.LastSuccessAtUtc is { } last && DateTimeOffset.UtcNow - last < TimeSpan.FromHours(24)) return;
            DiscoveryRunContext.Set(null, false);
            var factory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>();
            if (await CollectLargeModuleAsync(database, factory, domain.Id, domainName, module, cancellationToken))
                logger.LogInformation("Discovered the organizational unit structure of {Domain}.", domainName);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogWarning(exception, "Could not discover the organizational unit structure.");
        }
    }

    private async Task<ScanSettings> RecordWorkerIdentityAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var settings = await EnsureIdentityAsync(database, cancellationToken);
        return settings;
    }

    private static async Task<ScanSettings> EnsureIdentityAsync(WindgrassBPADbContext database, CancellationToken cancellationToken)
    {
        var settings = await database.ScanSettings.FindAsync([1], cancellationToken);
        if (settings is null)
        {
            settings = new ScanSettings { Id = 1 };
            database.ScanSettings.Add(settings);
        }
        settings.WorkerIdentity = OperatingSystem.IsWindows() ? System.Security.Principal.WindowsIdentity.GetCurrent().Name : Environment.UserName;
        settings.WorkerIdentityAtUtc = DateTimeOffset.UtcNow;
        await database.SaveChangesAsync(cancellationToken);
        return settings;
    }

    private async Task MarkInterruptedScansAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var interruptedScans = await database.ScanHistory
            .Where(item => item.Status == ScanStatus.Running)
            .ToListAsync(cancellationToken);
        if (interruptedScans.Count == 0)
        {
            return;
        }

        var completedAt = DateTimeOffset.UtcNow;
        foreach (var scan in interruptedScans)
        {
            scan.Status = ScanStatus.Failed;
            scan.CompletedAtUtc = completedAt;
            scan.ErrorSummary = "The discovery service stopped before this scan completed.";
        }

        await database.SaveChangesAsync(cancellationToken);
        logger.LogWarning("Marked {Count} interrupted discovery scans as failed.", interruptedScans.Count);
    }

    private async Task<bool> ProcessNextAsync(CancellationToken cancellationToken)
    {
        using var scope = scopeFactory.CreateScope();
        var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var scan = await database.ScanHistory
            .Where(item => item.Status == ScanStatus.Queued)
            .OrderBy(item => item.StartedAtUtc)
            .FirstOrDefaultAsync(cancellationToken);
        if (scan is null)
        {
            return false;
        }

        scan.Status = ScanStatus.Running;
        scan.StartedAtUtc = DateTimeOffset.UtcNow;
        await database.SaveChangesAsync(cancellationToken);
        logger.LogInformation("Started read-only Active Directory scan {ScanId}.", scan.Id);

        try
        {
            var readiness = scope.ServiceProvider.GetRequiredService<DiscoveryReadiness>();
            var unavailableReason = readiness.GetUnavailableReason();
            if (unavailableReason is not null)
            {
                throw new InvalidOperationException(unavailableReason);
            }

            var domain = await database.Domains.SingleAsync(
                item => item.Id == scan.DomainId,
                cancellationToken);
            var domainName = domain.DnsRoot;
            var currentDomain = await scope.ServiceProvider.GetRequiredService<DomainConfiguration>().GetAsync(cancellationToken);
            if (!string.Equals(domainName, currentDomain, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The queued scan does not match this computer's current Active Directory domain.");
            var domainSnapshot = Deserialize<DomainSnapshot>(
                await executor.ExecuteAsync(PowerShellDiscoveryCommand.Domain, domainName, cancellationToken));
            if (!string.Equals(domainSnapshot.DnsRoot, domain.DnsRoot, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The domain controller returned '{domainSnapshot.DnsRoot}', not the configured domain '{domain.DnsRoot}'.");
            }

            domain.DomainSid = domainSnapshot.DomainSid;
            await database.SaveChangesAsync(cancellationToken);

            var scanSettings = await EnsureIdentityAsync(database, cancellationToken);
            var extended = scanSettings.ExtendedChecks && ScanScope.IsDomainAccount(scanSettings.WorkerIdentity);
            scan.ExtendedChecksUsed = false;
            await database.SaveChangesAsync(cancellationToken);
            var watchedGroups = await database.SmtpSettings.AsNoTracking().Where(s => s.Id == 1)
                .Select(s => s.SensitiveGroups).SingleOrDefaultAsync(cancellationToken);
            DiscoveryRunContext.Set(ScanScope.Parse(scanSettings.ScopeJson), extended, ScanScope.IsRecursive(scanSettings.ScopeJson),
                watchedGroups?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            var factory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>();
            var users = await CollectItemsAsync<UserSnapshot>(PowerShellDiscoveryCommand.Users, domainName, domain.Id, factory, UpsertUsersAsync, cancellationToken);
            var computers = await CollectItemsAsync<ComputerSnapshot>(PowerShellDiscoveryCommand.Computers, domainName, domain.Id, factory, UpsertComputersAsync, cancellationToken);
            var groups = await CollectItemsAsync<GroupSnapshot>(PowerShellDiscoveryCommand.Groups, domainName, domain.Id, factory, UpsertGroupsAsync, cancellationToken);

            var failedModules = new List<string>();
            var modules = new List<PowerShellDiscoveryCommand>
            {
                PowerShellDiscoveryCommand.OrganizationalUnits,
                PowerShellDiscoveryCommand.GroupPolicy,
                PowerShellDiscoveryCommand.Dns,
                PowerShellDiscoveryCommand.SitesAndSubnets,
                PowerShellDiscoveryCommand.DomainControllers,
                PowerShellDiscoveryCommand.Relationships,
                PowerShellDiscoveryCommand.Replication,
                PowerShellDiscoveryCommand.ServicePrincipalNames,
                PowerShellDiscoveryCommand.Compliance
            };
            if (extended)
                modules.AddRange([PowerShellDiscoveryCommand.DomainControllerDiagnostics, PowerShellDiscoveryCommand.DomainControllerEventLogs,
                    PowerShellDiscoveryCommand.DnsServerSettings, PowerShellDiscoveryCommand.GroupPolicyAnalysis]);
            foreach (var module in modules)
            {
                if (extended && scan.ExtendedChecksUsed is false && module == PowerShellDiscoveryCommand.DomainControllerDiagnostics)
                {
                    scan.ExtendedChecksUsed = true;
                    await database.SaveChangesAsync(cancellationToken);
                }
                var succeeded = module is not (PowerShellDiscoveryCommand.SitesAndSubnets or PowerShellDiscoveryCommand.DomainControllers
                    or PowerShellDiscoveryCommand.Replication or PowerShellDiscoveryCommand.Compliance)
                    ? await CollectLargeModuleAsync(database, factory, domain.Id, domainName, module, cancellationToken)
                    : await CollectModuleAsync(database, domain.Id, domainName, module, cancellationToken);
                if (!succeeded)
                {
                    failedModules.Add(module.ToString());
                }
            }

            scan.Status = ScanStatus.Completed;
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            scan.ErrorSummary = failedModules.Count == 0 ? null
                : $"Some optional discovery modules failed: {string.Join(", ", failedModules)}. See their pages for details.";
            await database.SaveChangesAsync(cancellationToken);
            logger.LogInformation(
                "Completed read-only Active Directory scan {ScanId}: {Users} users, {Computers} computers and {Groups} groups.",
                scan.Id,
                users,
                computers,
                groups);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            scan.Status = ScanStatus.Cancelled;
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            await database.SaveChangesAsync(CancellationToken.None);
            throw;
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Read-only Active Directory scan {ScanId} failed.", scan.Id);
            scan.Status = ScanStatus.Failed;
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            scan.ErrorSummary = exception.Message.Length <= 2000
                ? exception.Message
                : exception.Message[..2000];
            await database.SaveChangesAsync(cancellationToken);
        }

        return true;
    }

    private async Task<bool> CollectLargeModuleAsync(WindgrassBPADbContext database, IDbContextFactory<WindgrassBPADbContext> factory,
        Guid domainId, string domainName, PowerShellDiscoveryCommand module, CancellationToken token)
    {
        var name = module.ToString();
        var snapshot = await database.DiscoveryModuleSnapshots.FindAsync([domainId, name], token);
        if (snapshot is null)
        {
            snapshot = new DiscoveryModuleSnapshot { DomainId = domainId, Module = name };
            database.DiscoveryModuleSnapshots.Add(snapshot);
        }
        var oldGeneration = snapshot.Generation;
        var oldData = snapshot.DataJson;
        var oldSuccess = snapshot.LastSuccessAtUtc;
        var generation = Guid.NewGuid();
        snapshot.LastAttemptAtUtc = DateTimeOffset.UtcNow;
        try
        {
            var batch = new List<DiscoveryRecord>(500);
            async Task FlushAsync()
            {
                if (batch.Count == 0) return;
                await using var target = await factory.CreateDbContextAsync(token);
                target.DiscoveryRecords.AddRange(batch);
                await target.SaveChangesAsync(token);
                batch.Clear();
            }
            await foreach (var json in executor.ExecuteItemsAsync(module, domainName, token))
            {
                var item = Deserialize<DiscoveryItem>(json);
                if (string.IsNullOrWhiteSpace(item.Name) || string.IsNullOrWhiteSpace(item.Type))
                    throw new InvalidOperationException("The discovery module returned an item without a name or type.");
                batch.Add(new DiscoveryRecord { DomainId = domainId, Module = name, Generation = generation,
                    Name = item.Name, Type = item.Type, Detail = item.Detail, Related = item.Related,
                    NameHash = DirectoryContainer.Hash(item.Name), RelatedHash = DirectoryContainer.Hash(item.Related) });
                if (batch.Count == 500) await FlushAsync();
            }
            await FlushAsync();
            if (module == PowerShellDiscoveryCommand.Relationships && snapshot.LastSuccessAtUtc is not null)
            {
                var watched = await database.SmtpSettings.AsNoTracking().Where(s => s.Id == 1)
                    .Select(s => s.SensitiveGroups).SingleOrDefaultAsync(token);
                var names = watched?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
                if (names.Length > 0)
                {
                    async Task<List<DiscoveryItem>> LoadWatched(Guid id) =>
                        await database.DiscoveryRecords.AsNoTracking().Where(r => r.DomainId == domainId && r.Module == name &&
                            r.Generation == id && ((r.Related != null && names.Contains(r.Related)) || (r.Detail != null && names.Contains(r.Detail))))
                            .Select(r => new DiscoveryItem(r.Name, r.Type, r.Detail, r.Related)).ToListAsync(token);
                    var previous = oldGeneration.HasValue ? await LoadWatched(oldGeneration.Value) :
                        snapshot.DataJson is null ? [] : DeserializeList<DiscoveryItem>(snapshot.DataJson);
                    await QueueGroupChangeAlertAsync(database, previous, await LoadWatched(generation), token);
                }
            }
            snapshot.Generation = generation;
            snapshot.DataJson = null;
            snapshot.LastSuccessAtUtc = DateTimeOffset.UtcNow;
            snapshot.Error = null;
            await database.SaveChangesAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is InvalidOperationException or JsonException or System.ComponentModel.Win32Exception or IOException or
            Microsoft.Data.SqlClient.SqlException or DbUpdateException)
        {
            logger.LogWarning(ex, "Streaming discovery module {Module} failed for {Domain}.", name, domainName);
            snapshot.Generation = oldGeneration;
            snapshot.DataJson = oldData;
            snapshot.LastSuccessAtUtc = oldSuccess;
            foreach (var entry in database.ChangeTracker.Entries<EmailDelivery>().Where(e => e.State == EntityState.Added))
                entry.State = EntityState.Detached;
            snapshot.Error = ex.Message.Length <= 2000 ? ex.Message : ex.Message[..2000];
            await database.SaveChangesAsync(token);
            return false;
        }
        try
        {
            await database.DiscoveryRecords.Where(r => r.DomainId == domainId && r.Module == name && r.Generation != generation &&
                (!oldGeneration.HasValue || r.Generation != oldGeneration.Value)).ExecuteDeleteAsync(token);
        }
        catch (Microsoft.Data.SqlClient.SqlException ex) { logger.LogWarning(ex, "Could not remove old {Module} records.", name); }
        return true;
    }

    private async Task<bool> CollectModuleAsync(
        WindgrassBPADbContext database,
        Guid domainId,
        string domainName,
        PowerShellDiscoveryCommand module,
        CancellationToken cancellationToken)
    {
        var name = module.ToString();
        var snapshot = await database.DiscoveryModuleSnapshots.FindAsync([domainId, name], cancellationToken);
        if (snapshot is null)
        {
            snapshot = new DiscoveryModuleSnapshot { DomainId = domainId, Module = name };
            database.DiscoveryModuleSnapshots.Add(snapshot);
        }

        snapshot.LastAttemptAtUtc = DateTimeOffset.UtcNow;
        try
        {
            var json = await executor.ExecuteAsync(module, domainName, cancellationToken);
            var items = DeserializeList<DiscoveryItem>(json);
            if (items.Any(item => string.IsNullOrWhiteSpace(item.Name) || string.IsNullOrWhiteSpace(item.Type)))
            {
                throw new InvalidOperationException("The discovery module returned an item without a name or type.");
            }
            if (module == PowerShellDiscoveryCommand.Relationships && snapshot.LastSuccessAtUtc is not null && snapshot.DataJson is not null)
                await QueueGroupChangeAlertAsync(database, DeserializeList<DiscoveryItem>(snapshot.DataJson), items, cancellationToken);
            snapshot.DataJson = json;
            snapshot.LastSuccessAtUtc = DateTimeOffset.UtcNow;
            snapshot.Error = null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is InvalidOperationException or JsonException or
            System.ComponentModel.Win32Exception or IOException)
        {
            logger.LogWarning(exception, "Optional discovery module {Module} failed for {Domain}.", name, domainName);
            snapshot.Error = exception.Message.Length <= 2000 ? exception.Message : exception.Message[..2000];
        }

        await database.SaveChangesAsync(cancellationToken);
        return snapshot.Error is null;
    }

    private static async Task QueueGroupChangeAlertAsync(WindgrassBPADbContext database, List<DiscoveryItem> previous,
            List<DiscoveryItem> current, CancellationToken token)
        {
            var settings = await database.SmtpSettings.AsNoTracking().Where(s => s.Id == 1)
                .Select(s => new { s.SensitiveGroups, s.Recipients, s.AlertWebhookId }).SingleOrDefaultAsync(token);
            if (settings is null) return;
            var route = await AlertRouting.ResolveAsync(database, settings.AlertWebhookId, settings.Recipients, token);
            if (route is null) return;
            var watched = settings.SensitiveGroups.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (watched.Count == 0) return;
            Dictionary<string, DiscoveryItem> Index(IEnumerable<DiscoveryItem> items) => items
                .Where(i => i.Related is not null && (watched.Contains(i.Related) || (i.Detail is not null && watched.Contains(i.Detail))))
                .GroupBy(i => $"{i.Related}\0{i.Name}", StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var old = Index(previous);
            var next = Index(current);
            var changes = next.Where(pair => !old.ContainsKey(pair.Key)).Select(pair => $"Added: {pair.Value.Name} to {pair.Value.Related}")
                .Concat(old.Where(pair => !next.ContainsKey(pair.Key)).Select(pair => $"Removed: {pair.Value.Name} from {pair.Value.Related}"))
                .ToList();
            if (changes.Count == 0) return;
            database.EmailDeliveries.Add(new EmailDelivery { Subject = "WindgrassBPA sensitive group membership changes",
                Body = "Direct membership changes detected during discovery:\n\n" + string.Join('\n', changes),
                Recipients = route.Value.Recipients, WebhookId = route.Value.WebhookId });
        }

    private static T Deserialize<T>(string json) =>
        JsonSerializer.Deserialize<T>(json, JsonOptions)
        ?? throw new InvalidOperationException($"Discovery returned empty {typeof(T).Name} data.");

    private static List<T> DeserializeList<T>(string json) =>
        JsonSerializer.Deserialize<List<T>>(json, JsonOptions)
        ?? throw new InvalidOperationException($"Discovery returned invalid {typeof(T).Name} data.");

    private async Task<int> CollectItemsAsync<T>(PowerShellDiscoveryCommand command, string domainName, Guid domainId,
        IDbContextFactory<WindgrassBPADbContext> factory,
        Func<WindgrassBPADbContext, Guid, IReadOnlyList<T>, CancellationToken, Task> save,
        CancellationToken token)
    {
        var batch = new List<T>(500);
        var count = 0;
        async Task FlushAsync()
        {
            if (batch.Count == 0) return;
            await using var database = await factory.CreateDbContextAsync(token);
            await save(database, domainId, batch, token);
            count += batch.Count;
            batch.Clear();
        }
        await foreach (var json in executor.ExecuteItemsAsync(command, domainName, token))
        {
            batch.Add(Deserialize<T>(json));
            if (batch.Count == 500) await FlushAsync();
        }
        await FlushAsync();
        return count;
    }

    private static async Task UpsertUsersAsync(
        WindgrassBPADbContext database,
        Guid domainId,
        IReadOnlyList<UserSnapshot> snapshots,
        CancellationToken cancellationToken)
    {
        foreach (var batch in snapshots.Chunk(500))
        {
            var ids = batch.Select(item => item.ObjectGuid).ToArray();
            if (ids.Any(id => id == Guid.Empty))
            {
                throw new InvalidOperationException("AD returned a user without a valid object GUID.");
            }

            var existing = await database.Users
                .Where(item => ids.Contains(item.ObjectGuid))
                .ToDictionaryAsync(item => item.ObjectGuid, cancellationToken);
            foreach (var item in batch)
            {
                if (string.IsNullOrWhiteSpace(item.SamAccountName) ||
                    string.IsNullOrWhiteSpace(item.DistinguishedName))
                {
                    throw new InvalidOperationException("AD returned a user missing its account name or distinguished name.");
                }

                if (!existing.TryGetValue(item.ObjectGuid, out var user))
                {
                    user = new UserAccount
                    {
                        ObjectGuid = item.ObjectGuid,
                        DomainId = domainId,
                        SamAccountName = item.SamAccountName,
                        DistinguishedName = item.DistinguishedName
                    };
                    database.Users.Add(user);
                }

                user.Sid = item.Sid;
                user.SamAccountName = item.SamAccountName;
                user.UserPrincipalName = item.UserPrincipalName;
                user.DisplayName = item.DisplayName;
                user.DistinguishedName = item.DistinguishedName;
                user.ParentContainerDn = DirectoryContainer.ParentOf(item.DistinguishedName);
                user.ParentContainerHash = DirectoryContainer.Hash(user.ParentContainerDn);
                user.Country = item.Country;
                user.Office = item.Office;
                user.Enabled = item.Enabled;
                user.PasswordNeverExpires = item.PasswordNeverExpires;
                user.LastLogonAtUtc = item.LastLogonDate;
                user.LastSeenAtUtc = DateTimeOffset.UtcNow;
            }

            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private static async Task UpsertComputersAsync(
        WindgrassBPADbContext database,
        Guid domainId,
        IReadOnlyList<ComputerSnapshot> snapshots,
        CancellationToken cancellationToken)
    {
        foreach (var batch in snapshots.Chunk(500))
        {
            var ids = batch.Select(item => item.ObjectGuid).ToArray();
            if (ids.Any(id => id == Guid.Empty))
            {
                throw new InvalidOperationException("AD returned a computer without a valid object GUID.");
            }

            var existing = await database.Computers
                .Where(item => ids.Contains(item.ObjectGuid))
                .ToDictionaryAsync(item => item.ObjectGuid, cancellationToken);
            foreach (var item in batch)
            {
                if (string.IsNullOrWhiteSpace(item.SamAccountName) ||
                    string.IsNullOrWhiteSpace(item.DistinguishedName))
                {
                    throw new InvalidOperationException("AD returned a computer missing its account name or distinguished name.");
                }

                if (!existing.TryGetValue(item.ObjectGuid, out var computer))
                {
                    computer = new ComputerAccount
                    {
                        ObjectGuid = item.ObjectGuid,
                        DomainId = domainId,
                        SamAccountName = item.SamAccountName,
                        DistinguishedName = item.DistinguishedName
                    };
                    database.Computers.Add(computer);
                }

                computer.Sid = item.Sid;
                computer.SamAccountName = item.SamAccountName;
                computer.DistinguishedName = item.DistinguishedName;
                computer.ParentContainerDn = DirectoryContainer.ParentOf(item.DistinguishedName);
                computer.ParentContainerHash = DirectoryContainer.Hash(computer.ParentContainerDn);
                computer.DnsHostName = item.DnsHostName;
                computer.OperatingSystem = item.OperatingSystem;
                computer.Enabled = item.Enabled;
                computer.LastLogonAtUtc = item.LastLogonDate;
                computer.LastSeenAtUtc = DateTimeOffset.UtcNow;
            }

            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private static async Task UpsertGroupsAsync(
        WindgrassBPADbContext database,
        Guid domainId,
        IReadOnlyList<GroupSnapshot> snapshots,
        CancellationToken cancellationToken)
    {
        foreach (var batch in snapshots.Chunk(500))
        {
            var ids = batch.Select(item => item.ObjectGuid).ToArray();
            if (ids.Any(id => id == Guid.Empty))
            {
                throw new InvalidOperationException("AD returned a group without a valid object GUID.");
            }

            var existing = await database.Groups
                .Where(item => ids.Contains(item.ObjectGuid))
                .ToDictionaryAsync(item => item.ObjectGuid, cancellationToken);
            foreach (var item in batch)
            {
                if (string.IsNullOrWhiteSpace(item.SamAccountName) ||
                    string.IsNullOrWhiteSpace(item.DistinguishedName))
                {
                    throw new InvalidOperationException("AD returned a group missing its account name or distinguished name.");
                }

                if (!existing.TryGetValue(item.ObjectGuid, out var group))
                {
                    group = new SecurityGroup
                    {
                        ObjectGuid = item.ObjectGuid,
                        DomainId = domainId,
                        SamAccountName = item.SamAccountName,
                        DistinguishedName = item.DistinguishedName
                    };
                    database.Groups.Add(group);
                }

                group.Sid = item.Sid;
                group.SamAccountName = item.SamAccountName;
                group.DistinguishedName = item.DistinguishedName;
                group.ParentContainerDn = DirectoryContainer.ParentOf(item.DistinguishedName);
                group.ParentContainerHash = DirectoryContainer.Hash(group.ParentContainerDn);
                group.Description = item.Description;
                group.LastSeenAtUtc = DateTimeOffset.UtcNow;
            }

            await database.SaveChangesAsync(cancellationToken);
        }
    }

    private sealed record DomainSnapshot(string DnsRoot, string? DomainSid, string? Forest);
    private sealed record UserSnapshot(
        Guid ObjectGuid,
        string? Sid,
        string? SamAccountName,
        string? UserPrincipalName,
        string? DisplayName,
        string? DistinguishedName,
        bool Enabled,
        bool PasswordNeverExpires,
        DateTimeOffset? LastLogonDate,
        string? Country,
        string? Office);
    private sealed record ComputerSnapshot(
        Guid ObjectGuid,
        string? Sid,
        string? SamAccountName,
        string? DistinguishedName,
        string? DnsHostName,
        string? OperatingSystem,
        bool Enabled,
        DateTimeOffset? LastLogonDate);
    private sealed record GroupSnapshot(
        Guid ObjectGuid,
        string? Sid,
        string? SamAccountName,
        string? DistinguishedName,
        string? Description);
}
