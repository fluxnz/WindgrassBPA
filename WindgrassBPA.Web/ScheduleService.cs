using WindgrassBPA.Core.Entities;
using WindgrassBPA.Core.Validation;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record UpcomingReport(string Name, DateTimeOffset NextRunAtUtc, string? LastError);

public sealed class ScheduleService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domainConfiguration)
{
    public static readonly int[] Intervals = [5, 15, 30, 60, 180, 360, 720, 1440, 10080];

    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<TaskSchedule?> GetAsync(Guid? reportId, CancellationToken token = default) => await GetByKindAsync(reportId, false, token);

    public async Task<TaskSchedule?> GetAiAsync(CancellationToken token = default) => await GetByKindAsync(null, true, token);

    private async Task<TaskSchedule?> GetByKindAsync(Guid? reportId, bool ai, CancellationToken token)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await CurrentDomainAsync(db, false, token);
        return domain is null ? null : await db.TaskSchedules.AsNoTracking()
            .SingleOrDefaultAsync(s => s.Id == (ai ? AiKey(domain.Id) : Key(domain.Id, reportId)), token);
    }

    public Task SaveAsync(Guid? reportId, int intervalMinutes, CancellationToken token = default) =>
        SaveCoreAsync(reportId, false, intervalMinutes, token);

    public Task SaveAiAsync(int intervalMinutes, CancellationToken token = default) =>
        SaveCoreAsync(null, true, intervalMinutes, token);

    private async Task SaveCoreAsync(Guid? reportId, bool ai, int intervalMinutes, CancellationToken token)
    {
        if (intervalMinutes != 0 && !Intervals.Contains(intervalMinutes))
            throw new ArgumentException("Select a supported schedule interval.");
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await CurrentDomainAsync(db, intervalMinutes != 0, token);
        if (domain is null) return;
        if (reportId.HasValue && !await db.EventLogReports.AnyAsync(r => r.Id == reportId && r.DomainId == domain.Id, token))
            throw new InvalidOperationException("The saved report no longer exists.");
        var key = ai ? AiKey(domain.Id) : Key(domain.Id, reportId);
        var schedule = await db.TaskSchedules.SingleOrDefaultAsync(s => s.Id == key, token);
        if (intervalMinutes == 0)
        {
            if (schedule is not null) db.TaskSchedules.Remove(schedule);
        }
        else
        {
            if (schedule is null)
            {
                schedule = new TaskSchedule { Id = key, DomainId = domain.Id, ReportId = reportId };
                db.TaskSchedules.Add(schedule);
            }
            schedule.IntervalMinutes = intervalMinutes;
            schedule.NextRunAtUtc = DateTimeOffset.UtcNow.AddMinutes(intervalMinutes);
            schedule.LastError = null;
        }
        await db.SaveChangesAsync(token);
    }

    public async Task<List<UpcomingReport>> UpcomingReportsAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await CurrentDomainAsync(db, false, token);
        if (domain is null) return [];
        return await db.TaskSchedules.AsNoTracking().Where(s => s.DomainId == domain.Id && s.ReportId != null)
            .OrderBy(s => s.NextRunAtUtc)
            .Join(db.EventLogReports.AsNoTracking(), s => s.ReportId, r => (Guid?)r.Id,
                (s, r) => new UpcomingReport(r.Name, s.NextRunAtUtc, s.LastError))
            .ToListAsync(token);
    }

    internal static string AiKey(Guid domainId) => $"ai:{domainId:N}";

    internal static string Key(Guid domainId, Guid? reportId) =>
        reportId.HasValue ? $"report:{domainId:N}:{reportId:N}" : $"discovery:{domainId:N}";

    private async Task<Domain?> CurrentDomainAsync(WindgrassBPADbContext db, bool create, CancellationToken token)
    {
        var name = await domainConfiguration.GetAsync(token);
        if (!DnsDomainName.IsValid(name)) throw new InvalidOperationException("The host domain is unavailable.");
        name = name!.Trim().TrimEnd('.').ToLowerInvariant();
        var domain = await db.Domains.SingleOrDefaultAsync(d => d.DnsRoot == name, token);
        if (domain is null && create)
        {
            domain = new Domain { DnsRoot = name };
            db.Domains.Add(domain);
            await db.SaveChangesAsync(token);
        }
        return domain;
    }
}
