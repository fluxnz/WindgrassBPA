using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record AiInsightView(AiDiscoveryInsight? Insight, string Status);

public sealed class AiInsightService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domainConfiguration)
{
    public async Task<AiInsightView> GetAsync(string section, CancellationToken cancellationToken = default)
    {
        if (!AiInsightProcessor.Sections.Contains(section, StringComparer.Ordinal))
            throw new ArgumentException("Unsupported insight section.");
        if (!status.ConnectionStringConfigured) return new(null, "SQL Server is required for AI insights.");
        await using var database = await services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
            .CreateDbContextAsync(cancellationToken);
        var settings = await database.AiInsightConfigurations.AsNoTracking()
            .SingleOrDefaultAsync(item => item.Id == 1, cancellationToken);
        if (settings?.ProfileId is null) return new(null, "Automatic insights are disabled. An administrator can select a local model in AI Assistant settings.");
        var domainName = await domainConfiguration.GetAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(domainName)) return new(null, "This computer's Active Directory domain is unavailable.");
        var domain = await database.Domains.AsNoTracking()
            .SingleOrDefaultAsync(item => item.DnsRoot == domainName.Trim().TrimEnd('.').ToLowerInvariant(), cancellationToken);
        if (domain is null) return new(null, "Run a discovery scan to generate insights.");
        var scan = await database.ScanHistory.AsNoTracking()
            .Where(item => item.DomainId == domain.Id && item.Status == ScanStatus.Completed && item.CompletedAtUtc != null)
            .OrderByDescending(item => item.CompletedAtUtc).FirstOrDefaultAsync(cancellationToken);
        if (scan is null) return new(null, "Run a completed discovery scan to generate insights.");
        var profile = await database.AiAssistantProfiles.AsNoTracking()
            .Where(item => item.Id == settings.ProfileId && item.Location == "Local")
            .Select(item => new { item.Revision }).SingleOrDefaultAsync(cancellationToken);
        if (profile is null) return new(null, "The selected local insight profile is unavailable.");
        var insight = await database.AiDiscoveryInsights.AsNoTracking()
            .SingleOrDefaultAsync(item => item.DomainId == domain.Id && item.Section == section, cancellationToken);
        if (insight is null) return new(null, "The discovery service is waiting to generate this insight.");
        var stale = insight.ScanId != scan.Id || insight.ConfigurationRevision != settings.Revision ||
            insight.ProfileRevision != profile.Revision;
        var scheduled = await database.TaskSchedules.AsNoTracking()
            .AnyAsync(item => item.Id == ScheduleService.AiKey(domain.Id), cancellationToken);
        return new(insight, insight.ScanId == Guid.Empty ? "An earlier result is shown; a reassessment is queued and will update shortly."
            : stale && scheduled && insight.ConfigurationRevision == settings.Revision && insight.ProfileRevision == profile.Revision
                ? "Newer data has been collected; the next analysis follows the AI schedule."
            : stale ? "This insight is from an earlier scan or configuration; an update is pending."
            : "Generated automatically by the local model. Verify its advice against the collected data.");
    }

    public async Task RequestReassessmentAsync(string section, CancellationToken cancellationToken = default)
    {
        if (!AiInsightProcessor.Sections.Contains(section, StringComparer.Ordinal))
            throw new ArgumentException("Unsupported insight section.");
        if (!status.ConnectionStringConfigured) throw new InvalidOperationException("SQL Server is required for AI insights.");
        await using var database = await services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
            .CreateDbContextAsync(cancellationToken);
        var domainName = await domainConfiguration.GetAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(domainName)) throw new InvalidOperationException("This computer's Active Directory domain is unavailable.");
        var root = domainName.Trim().TrimEnd('.').ToLowerInvariant();
        var domainId = await database.Domains.AsNoTracking().Where(item => item.DnsRoot == root)
            .Select(item => (Guid?)item.Id).SingleOrDefaultAsync(cancellationToken)
            ?? throw new InvalidOperationException("Run a discovery scan before reassessing.");
        // An empty scan id marks the insight stale; the processor then regenerates it and its dependents (Findings, Dashboard).
        await database.AiDiscoveryInsights.Where(item => item.DomainId == domainId && item.Section == section)
            .ExecuteUpdateAsync(set => set.SetProperty(item => item.ScanId, Guid.Empty), cancellationToken);
    }
}
