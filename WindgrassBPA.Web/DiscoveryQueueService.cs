using WindgrassBPA.Core.Entities;
using WindgrassBPA.Core.Validation;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Infrastructure;

namespace WindgrassBPA.Web;

public sealed record ScanQueueResult(bool Queued, string Message, Guid? ScanId = null);

public sealed class DiscoveryQueueService(
    IServiceProvider serviceProvider,
    DatabaseConfigurationStatus databaseStatus,
    DomainConfiguration domainConfiguration,
    DiscoveryReadiness readiness)
{
    private IDbContextFactory<WindgrassBPADbContext> DatabaseFactory => databaseStatus.ConnectionStringConfigured
        ? serviceProvider.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("The WindgrassBPA database is not configured.");

    public async Task<List<ScanHistory>> GetRecentScansAsync(CancellationToken cancellationToken = default)
    {
        var domain = await domainConfiguration.GetAsync(cancellationToken)
            ?? throw new InvalidOperationException("This computer's Active Directory domain is unavailable.");
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domainIds = database.Domains.Where(item => item.DnsRoot == domain).Select(item => item.Id);
        return await database.ScanHistory
            .AsNoTracking().Where(item => domainIds.Contains(item.DomainId))
            .OrderByDescending(scan => scan.StartedAtUtc)
            .Take(100)
            .ToListAsync(cancellationToken);
    }

    public async Task<ScanQueueResult> QueueReadOnlyScanAsync(CancellationToken cancellationToken = default)
    {
        if (!databaseStatus.ConnectionStringConfigured)
        {
            return new(false, "Configure SQL Server before queuing discovery.");
        }

        var unavailableReason = readiness.GetUnavailableReason();
        if (unavailableReason is not null)
        {
            return new(false, unavailableReason);
        }

        var domainName = await domainConfiguration.GetAsync(cancellationToken);
        if (!DnsDomainName.IsValid(domainName))
        {
            return new(false, "This computer's Active Directory DNS domain could not be determined.");
        }

        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var domain = await database.Domains.SingleOrDefaultAsync(
            item => item.DnsRoot == domainName!.Trim().TrimEnd('.').ToLowerInvariant(),
            cancellationToken);
        if (domain is null)
        {
            domain = new Domain { DnsRoot = domainName!.Trim().TrimEnd('.').ToLowerInvariant() };
            database.Domains.Add(domain);
            await database.SaveChangesAsync(cancellationToken);
        }

        var scan = new ScanHistory
        {
            DomainId = domain.Id,
            Module = "ActiveDirectory",
            Status = ScanStatus.Queued,
            StartedAtUtc = DateTimeOffset.UtcNow
        };
        database.ScanHistory.Add(scan);
        await database.SaveChangesAsync(cancellationToken);

        return new(true, $"Read-only discovery queued for {domain.DnsRoot}.", scan.Id);
    }
}
