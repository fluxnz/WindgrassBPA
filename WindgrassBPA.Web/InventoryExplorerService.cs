using WindgrassBPA.Core.Entities;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record InventoryFilters(string Search, string Status, string Country, string Office, DateTimeOffset? LastLogonBefore);
public sealed class InventoryRow
{
    public Guid Id { get; init; }
    public required string Account { get; init; }
    public string? DisplayName { get; init; }
    public required string DistinguishedName { get; init; }
    public string? Container { get; init; }
    public string? ContainerHash { get; init; }
    public bool? Enabled { get; init; }
    public DateTimeOffset? LastLogon { get; init; }
    public string? Country { get; init; }
    public string? Office { get; init; }
}
public sealed record InventoryBucket(string? Name, int Count, int Enabled, int Disabled);
public sealed record InventoryPage<T>(List<T> Items, int Total);

public sealed class InventoryExplorerService(IServiceProvider services, DatabaseConfigurationStatus status,
    DomainConfiguration domainConfiguration, DirectoryInventoryService inventory)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<InventoryPage<InventoryBucket>> BucketsAsync(string kind, string dimension, InventoryFilters filters,
        int page, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var rows = await QueryAsync(db, kind, filters, token);
        if (dimension is not ("Container" or "Country" or "Office") || (kind != "Users" && dimension != "Container"))
            throw new ArgumentException("Unsupported summary dimension.");
        var groups = rows.GroupBy(r => dimension == "Country" ? r.Country : dimension == "Office" ? r.Office : r.Container);
        var total = await groups.CountAsync(token);
        var pageGroups = groups.OrderBy(g => g.Key).Skip(Math.Max(page, 0) * 20).Take(20);
        var items = kind == "Groups"
            ? await pageGroups.Select(g => new InventoryBucket(g.Key, g.Count(), 0, 0)).ToListAsync(token)
            : await pageGroups.Select(g => new InventoryBucket(g.Key, g.Count(), g.Count(r => r.Enabled == true),
                g.Count(r => r.Enabled == false))).ToListAsync(token);
        return new(items, total);
    }

    public async Task<InventoryPage<InventoryRow>> RowsAsync(string kind, string dimension, string? bucket,
        InventoryFilters filters, int page, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var rows = await QueryAsync(db, kind, filters, token);
        rows = dimension switch
        {
            "Container" => rows.Where(r => r.ContainerHash == DirectoryContainer.Hash(bucket) && r.Container == bucket),
            "Country" when kind == "Users" => rows.Where(r => r.Country == bucket),
            "Office" when kind == "Users" => rows.Where(r => r.Office == bucket),
            _ => throw new ArgumentException("Unsupported summary dimension.")
        };
        var total = await rows.CountAsync(token);
        return new(await rows.OrderBy(r => r.Account).ThenBy(r => r.Id).Skip(Math.Max(page, 0) * 20).Take(20).ToListAsync(token), total);
    }

    public async Task<InventoryPage<DiscoveryItem>> MembershipsAsync(string distinguishedName, bool forGroup, int page, CancellationToken token = default)
    {
        var snapshot = await inventory.GetModulePageAsync(PowerShellDiscoveryCommand.Relationships, "", page, distinguishedName, forGroup, token)
            ?? throw new InvalidOperationException("Group membership has not been collected.");
        if (snapshot.LastSuccessAtUtc is null) throw new InvalidOperationException("Group membership collection has not succeeded.");
        if (snapshot.Error is not null) throw new InvalidOperationException("The latest group membership collection failed; check Nested Groups.");
        return new(snapshot.Items, snapshot.Total);
    }

    public async Task<InventoryRow?> UserByDnAsync(string distinguishedName, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var rows = await QueryAsync(db, "Users", new InventoryFilters("", "All", "", "", null), token);
        return await rows.FirstOrDefaultAsync(r => r.DistinguishedName == distinguishedName, token);
    }

    private async Task<IQueryable<InventoryRow>> QueryAsync(WindgrassBPADbContext db, string kind, InventoryFilters filters, CancellationToken token)
    {
        var name = await domainConfiguration.GetAsync(token) ?? throw new InvalidOperationException("The host domain is unavailable.");
        var ids = db.Domains.Where(d => d.DnsRoot == name).Select(d => d.Id);
        IQueryable<InventoryRow> rows = kind switch
        {
            "Users" => db.Users.AsNoTracking().Where(u => ids.Contains(u.DomainId)).Select(u =>
                new InventoryRow { Id = u.ObjectGuid, Account = u.SamAccountName, DisplayName = u.DisplayName,
                    DistinguishedName = u.DistinguishedName, Container = u.ParentContainerDn, ContainerHash = u.ParentContainerHash,
                    Enabled = u.Enabled, LastLogon = u.LastLogonAtUtc, Country = u.Country, Office = u.Office }),
            "Computers" => db.Computers.AsNoTracking().Where(c => ids.Contains(c.DomainId)).Select(c =>
                new InventoryRow { Id = c.ObjectGuid, Account = c.SamAccountName, DisplayName = c.DnsHostName,
                    DistinguishedName = c.DistinguishedName, Container = c.ParentContainerDn, ContainerHash = c.ParentContainerHash,
                    Enabled = c.Enabled, LastLogon = c.LastLogonAtUtc }),
            "Groups" => db.Groups.AsNoTracking().Where(g => ids.Contains(g.DomainId)).Select(g =>
                new InventoryRow { Id = g.ObjectGuid, Account = g.SamAccountName, DisplayName = g.Description,
                    DistinguishedName = g.DistinguishedName, Container = g.ParentContainerDn, ContainerHash = g.ParentContainerHash }),
            _ => throw new ArgumentException("Unsupported inventory type.")
        };
        if (!string.IsNullOrWhiteSpace(filters.Search))
        {
            var search = filters.Search.Trim();
            rows = rows.Where(r => r.Account.Contains(search) || (r.DisplayName != null && r.DisplayName.Contains(search)) ||
                r.DistinguishedName.Contains(search));
        }
        if (filters.Status == "Enabled") rows = rows.Where(r => r.Enabled == true);
        else if (filters.Status == "Disabled") rows = rows.Where(r => r.Enabled == false);
        else if (filters.Status != "All") throw new ArgumentException("Unsupported account status.");
        if (!string.IsNullOrWhiteSpace(filters.Country)) rows = rows.Where(r => r.Country == filters.Country.Trim());
        if (!string.IsNullOrWhiteSpace(filters.Office)) rows = rows.Where(r => r.Office == filters.Office.Trim());
        if (filters.LastLogonBefore is not null)
            rows = rows.Where(r => r.LastLogon == null || r.LastLogon < filters.LastLogonBefore);
        return rows;
    }
}
