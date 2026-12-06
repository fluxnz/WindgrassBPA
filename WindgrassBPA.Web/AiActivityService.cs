using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record AiActivitySummary(Guid RunId, Guid DomainId, Guid ScanId, Guid ProfileRevision,
    Guid ConfigurationRevision, string Section, string Model, string Status, DateTimeOffset StartedAtUtc,
    DateTimeOffset UpdatedAtUtc, string? Error, bool HasPrompt, bool HasResponse);
public sealed record AiActivityMessages(string? Prompt, string? Response);
public sealed record AiSectionProgress(string Section, string Status, string? Response, string? Error);
public sealed record AiActivityView(string Status, AiActivitySummary? Activity, IReadOnlyList<AiSectionProgress> Sections,
    AiActivitySummary? LastFailure = null);

public sealed class AiActivityService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domainConfiguration)
{
    public async Task<AiActivityView> GetAsync(CancellationToken cancellationToken = default)
    {
        if (!status.ConnectionStringConfigured) return new("SQL Server is required for AI logs.", null, []);
        await using var database = await services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
            .CreateDbContextAsync(cancellationToken);
        var domainName = await domainConfiguration.GetAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(domainName)) return new("This computer's Active Directory domain is unavailable.", null, []);
        var domainId = await database.Domains.AsNoTracking()
            .Where(item => item.DnsRoot == domainName.Trim().TrimEnd('.').ToLowerInvariant())
            .Select(item => (Guid?)item.Id).SingleOrDefaultAsync(cancellationToken);
        if (domainId is null) return new("Run a discovery scan to generate AI logs.", null, []);

        var settings = await database.AiInsightConfigurations.AsNoTracking()
            .SingleOrDefaultAsync(item => item.Id == 1, cancellationToken);
        var profile = settings?.ProfileId is null ? null : await database.AiAssistantProfiles.AsNoTracking()
            .Where(item => item.Id == settings.ProfileId && item.Location == "Local")
            .Select(item => new { item.Model, item.Revision }).SingleOrDefaultAsync(cancellationToken);
        var scanId = await database.ScanHistory.AsNoTracking()
            .Where(item => item.DomainId == domainId && item.Status == Core.Entities.ScanStatus.Completed && item.CompletedAtUtc != null)
            .OrderByDescending(item => item.CompletedAtUtc).Select(item => (Guid?)item.Id).FirstOrDefaultAsync(cancellationToken);
        var activity = await database.AiInsightActivities.AsNoTracking().Where(item => item.Id == 1 && item.DomainId == domainId)
            .Select(item => new AiActivitySummary(item.RunId, item.DomainId, item.ScanId, item.ProfileRevision,
                item.ConfigurationRevision, item.Section, item.Model, item.Status, item.StartedAtUtc, item.UpdatedAtUtc,
                item.Error, item.Prompt != null, item.Response != null)).SingleOrDefaultAsync(cancellationToken);
        var lastFailure = await database.AiInsightActivities.AsNoTracking().Where(item => item.Id == 2 && item.DomainId == domainId)
            .Select(item => new AiActivitySummary(item.RunId, item.DomainId, item.ScanId, item.ProfileRevision,
                item.ConfigurationRevision, item.Section, item.Model, item.Status, item.StartedAtUtc, item.UpdatedAtUtc,
                item.Error, item.Prompt != null, item.Response != null)).SingleOrDefaultAsync(cancellationToken);
        var insights = await database.AiDiscoveryInsights.AsNoTracking().Where(item => item.DomainId == domainId)
            .Select(item => new { item.Section, item.ScanId, item.ProfileRevision, item.ConfigurationRevision, item.Text, item.Error })
            .ToDictionaryAsync(item => item.Section, cancellationToken);
        var message = settings?.ProfileId is null ? "Automatic insights are disabled."
            : profile is null ? "The selected local model is unavailable."
            : scanId is null ? "Run a completed discovery scan to generate insights."
            : $"Automatic insights are enabled for {profile.Model}.";
        var rows = AiInsightProcessor.Sections.Where(section => !AiInsightProcessor.ExtendedSections.Contains(section) || insights.ContainsKey(section)).Select(section =>
        {
            insights.TryGetValue(section, out var item);
            var matches = item is not null && item.ScanId == scanId && item.ProfileRevision == profile?.Revision &&
                item.ConfigurationRevision == settings?.Revision;
            var active = activity is not null && activity.Section == section && activity.ScanId == scanId &&
                activity.ProfileRevision == profile?.Revision && activity.ConfigurationRevision == settings?.Revision &&
                activity.Status is "Preparing" or "Waiting";
            var state = settings?.ProfileId is null ? "Disabled"
                : profile is null || scanId is null ? "Unavailable"
                : active ? activity!.Status == "Preparing" ? "Preparing data" : "Waiting for model"
                : !matches ? "Pending"
                : item!.Error is not null ? "Retry scheduled" : "Completed";
            return new AiSectionProgress(section, state, matches ? item?.Text : null, matches ? item?.Error : null);
        }).ToArray();
        return new(message, activity, rows, lastFailure);
    }

    public async Task<AiActivityMessages?> GetMessagesAsync(Guid runId, CancellationToken cancellationToken = default)
    {
        if (!status.ConnectionStringConfigured) throw new InvalidOperationException("SQL Server is required for AI logs.");
        await using var database = await services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
            .CreateDbContextAsync(cancellationToken);
        var domainName = await domainConfiguration.GetAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(domainName)) throw new InvalidOperationException("This computer's Active Directory domain is unavailable.");
        return await database.AiInsightActivities.AsNoTracking()
            .Join(database.Domains.AsNoTracking().Where(item => item.DnsRoot == domainName.Trim().TrimEnd('.').ToLowerInvariant()),
                activity => activity.DomainId, domain => domain.Id, (activity, _) => activity)
            .Where(item => item.RunId == runId)
            .Select(item => new AiActivityMessages(item.Prompt, item.Response))
            .SingleOrDefaultAsync(cancellationToken);
    }
}
