using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using WindgrassBPA.Discovery.PowerShell;

namespace WindgrassBPA.Web;

public sealed record DirectorySummary(
    int Users,
    int Computers,
    int Groups,
    int OpenFindings,
    ScanHistory? LatestScan);

public sealed class DirectoryInventoryService(
    IServiceProvider serviceProvider,
    DatabaseConfigurationStatus databaseStatus,
    DomainConfiguration domainConfiguration)
{
    private IDbContextFactory<WindgrassBPADbContext> DatabaseFactory => databaseStatus.ConnectionStringConfigured
        ? serviceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("The WindgrassBPA database is not configured.");

    public async Task<List<UserAccount>> GetUsersAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.Users.AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderBy(user => user.SamAccountName)
            .Take(100)
            .ToListAsync(cancellationToken);
    }

    public async Task<List<ComputerAccount>> GetComputersAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.Computers.AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderBy(computer => computer.SamAccountName)
            .Take(100)
            .ToListAsync(cancellationToken);
    }

    public async Task<List<SecurityGroup>> GetGroupsAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.Groups.AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderBy(group => group.SamAccountName)
            .Take(100)
            .ToListAsync(cancellationToken);
    }

    public async Task<List<Finding>> GetFindingsAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.Findings.AsNoTracking().Where(item => domainIds.Contains(item.DomainId) &&
                item.Status != FindingStatus.Resolved && item.Status != FindingStatus.Accepted)
            .OrderByDescending(finding => finding.DetectedAtUtc)
            .ToListAsync(cancellationToken);
    }

    public async Task<List<AiFinding>> GetAiFindingsAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.AiFindings.AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderByDescending(item => item.AssessedAtUtc).ToListAsync(cancellationToken);
    }

    public async Task<ModuleInventory?> GetModuleAsync(
        string domainName, PowerShellDiscoveryCommand module, CancellationToken cancellationToken = default)
    {
        var currentDomain = await RequireDomainAsync(cancellationToken);
        if (!string.Equals(domainName.Trim().TrimEnd('.'), currentDomain, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Discovery data is restricted to this computer's domain.");
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var snapshot = await database.DiscoveryModuleSnapshots.AsNoTracking()
            .Join(database.Domains.AsNoTracking(), item => item.DomainId, domain => domain.Id,
                (item, domain) => new { item, domain.DnsRoot })
            .Where(item => item.DnsRoot == domainName && item.item.Module == module.ToString())
            .Select(item => item.item)
            .SingleOrDefaultAsync(cancellationToken);
        if (snapshot is null)
        {
            return null;
        }
        if (snapshot.Generation is not null)
            throw new InvalidOperationException("This module must be queried using paged discovery records.");

        var items = snapshot.DataJson is null
            ? []
            : JsonSerializer.Deserialize<List<DiscoveryItem>>(snapshot.DataJson,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidOperationException("Stored discovery data is invalid.");
        return new(snapshot.LastAttemptAtUtc, snapshot.LastSuccessAtUtc, snapshot.Error, items);
    }

    public async Task<ModuleInventoryPage?> GetModulePageAsync(PowerShellDiscoveryCommand module, string filter, int page,
        string? membershipDn = null, bool forGroup = false, CancellationToken token = default)
    {
        var domain = await RequireDomainAsync(token);
        await using var db = await DatabaseFactory.CreateDbContextAsync(token);
        var snapshot = await db.DiscoveryModuleSnapshots.AsNoTracking()
            .Join(db.Domains.AsNoTracking().Where(d => d.DnsRoot == domain), s => s.DomainId, d => d.Id, (s, _) => s)
            .SingleOrDefaultAsync(s => s.Module == module.ToString(), token);
        if (snapshot is null) return null;
        if (snapshot.Generation is null)
        {
            var old = snapshot.DataJson is null ? [] : JsonSerializer.Deserialize<List<DiscoveryItem>>(snapshot.DataJson,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidOperationException("Stored discovery data is invalid.");
            var filtered = old.Where(i => (membershipDn is null || string.Equals(forGroup ? i.Related : i.Name, membershipDn, StringComparison.OrdinalIgnoreCase)) &&
                (string.IsNullOrWhiteSpace(filter) || i.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                 i.Type.Contains(filter, StringComparison.OrdinalIgnoreCase) || (i.Detail?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
                 (i.Related?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false))).ToList();
            return new(snapshot.LastSuccessAtUtc, snapshot.Error, filtered.Count, filtered.Skip(Math.Max(page, 0) * 20).Take(20).ToList());
        }
        var records = db.DiscoveryRecords.AsNoTracking().Where(r => r.DomainId == snapshot.DomainId &&
            r.Module == snapshot.Module && r.Generation == snapshot.Generation);
        if (membershipDn is not null)
        {
            var hash = DirectoryContainer.Hash(membershipDn);
            records = forGroup ? records.Where(r => r.RelatedHash == hash && r.Related == membershipDn)
                : records.Where(r => r.NameHash == hash && r.Name == membershipDn);
        }
        if (!string.IsNullOrWhiteSpace(filter))
        {
            filter = filter.Trim();
            records = records.Where(r => r.Name.Contains(filter) || r.Type.Contains(filter) ||
                (r.Detail != null && r.Detail.Contains(filter)) || (r.Related != null && r.Related.Contains(filter)));
        }
        var total = await records.CountAsync(token);
        var items = await records.OrderBy(r => r.Name).ThenBy(r => r.Id).Skip(Math.Max(page, 0) * 20).Take(20)
            .Select(r => new DiscoveryItem(r.Name, r.Type, r.Detail, r.Related)).ToListAsync(token);
        return new(snapshot.LastSuccessAtUtc, snapshot.Error, total, items);
    }

    public async Task<DirectorySummary> GetSummaryAsync(CancellationToken cancellationToken = default)
    {
        var domain = await RequireDomainAsync(cancellationToken);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        var users = await database.Users.CountAsync(item => domainIds.Contains(item.DomainId), cancellationToken);
        var computers = await database.Computers.CountAsync(item => domainIds.Contains(item.DomainId), cancellationToken);
        var groups = await database.Groups.CountAsync(item => domainIds.Contains(item.DomainId), cancellationToken);
        var openFindings = await database.Findings
            .CountAsync(finding => domainIds.Contains(finding.DomainId) && finding.Status != FindingStatus.Resolved &&
                finding.Status != FindingStatus.Accepted, cancellationToken);
        openFindings += await database.AiFindings.CountAsync(finding => domainIds.Contains(finding.DomainId) &&
            finding.Status != FindingStatus.Resolved && finding.Status != FindingStatus.Accepted, cancellationToken);
        var latestScan = await database.ScanHistory.AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderByDescending(scan => scan.StartedAtUtc)
            .FirstOrDefaultAsync(cancellationToken);

        return new(users, computers, groups, openFindings, latestScan);
    }

    private async Task<string> RequireDomainAsync(CancellationToken cancellationToken) =>
        await domainConfiguration.GetAsync(cancellationToken)
        ?? throw new InvalidOperationException("This computer's Active Directory domain is unavailable.");
}

public sealed record ModuleInventory(
    DateTimeOffset LastAttemptAtUtc,
    DateTimeOffset? LastSuccessAtUtc,
    string? Error,
    List<DiscoveryItem> Items);

public sealed record ModuleInventoryPage(DateTimeOffset? LastSuccessAtUtc, string? Error, int Total, List<DiscoveryItem> Items);
