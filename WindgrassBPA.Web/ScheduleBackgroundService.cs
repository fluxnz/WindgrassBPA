using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed class ScheduleBackgroundService(IServiceScopeFactory scopes, ILogger<ScheduleBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                var schedule = await db.TaskSchedules.OrderBy(s => s.NextRunAtUtc)
                    .FirstOrDefaultAsync(s => s.NextRunAtUtc <= DateTimeOffset.UtcNow, stoppingToken);
                if (schedule is null) { await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); continue; }
                await ProcessAsync(scope.ServiceProvider, db, schedule, DateTimeOffset.UtcNow, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (DbUpdateConcurrencyException) { logger.LogInformation("A schedule changed while it was being processed."); }
            catch (Exception ex)
            {
                logger.LogError(ex, "Scheduled job processing failed.");
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
        }
    }

    internal static async Task ProcessAsync(IServiceProvider services, WindgrassBPADbContext db, TaskSchedule schedule,
        DateTimeOffset now, CancellationToken token)
    {
        if (!ScheduleService.Intervals.Contains(schedule.IntervalMinutes))
            throw new InvalidOperationException("The schedule has an invalid interval.");
        var domain = await db.Domains.AsNoTracking().SingleAsync(d => d.Id == schedule.DomainId, token);
        var current = await services.GetRequiredService<DomainConfiguration>().GetAsync(token);
        schedule.LastError = null;
        if (!string.Equals(domain.DnsRoot, current, StringComparison.OrdinalIgnoreCase))
            schedule.LastError = "The schedule does not match the host domain.";
        else if (schedule.Id.StartsWith("ai:", StringComparison.Ordinal))
        {
            // Marks every insight stale; the AI processor regenerates sections in order, then Findings and Dashboard.
            await db.AiDiscoveryInsights.Where(i => i.DomainId == domain.Id)
                .ExecuteUpdateAsync(set => set.SetProperty(i => i.ScanId, Guid.Empty), token);
        }
        else if (schedule.ReportId is null)
        {
            var reason = services.GetRequiredService<DiscoveryReadiness>().GetUnavailableReason();
            if (reason is not null) schedule.LastError = reason;
            else if (await db.ScanHistory.AnyAsync(s => s.DomainId == domain.Id &&
                (s.Status == ScanStatus.Queued || s.Status == ScanStatus.Running), token))
                schedule.LastError = "A scan is already queued or running; this occurrence was skipped.";
            else db.ScanHistory.Add(new ScanHistory
            {
                DomainId = domain.Id, Module = "ActiveDirectory", Status = ScanStatus.Queued, StartedAtUtc = now
            });
        }
        else
        {
            var report = await db.EventLogReports.AsNoTracking()
                .SingleOrDefaultAsync(r => r.Id == schedule.ReportId && r.DomainId == domain.Id, token);
            if (report is null) schedule.LastError = "The saved report no longer exists.";
            else if (!await db.EventLogCredentials.AnyAsync(c => c.Id == 1, token))
                schedule.LastError = "The event-log account is not configured.";
            else if (await db.EventLogRuns.AnyAsync(r => r.ReportId == report.Id && (r.Status == "Queued" || r.Status == "Running"), token))
                schedule.LastError = "A report run is already queued or running; this occurrence was skipped.";
            else db.EventLogRuns.Add(new EventLogRun
            {
                DomainId = domain.Id, ReportId = report.Id, ReportName = report.Name, ControllersJson = report.ControllersJson,
                LogName = report.LogName, EventIds = report.EventIds, Timeframe = report.Timeframe,
                EmailOnCompletion = report.EmailOnCompletion, QueuedAtUtc = now
            });
        }
        schedule.NextRunAtUtc = NextRun(schedule.NextRunAtUtc, schedule.IntervalMinutes, now);
        await db.SaveChangesAsync(token);
    }

    public static DateTimeOffset NextRun(DateTimeOffset due, int intervalMinutes, DateTimeOffset now)
    {
        if (!ScheduleService.Intervals.Contains(intervalMinutes)) throw new ArgumentOutOfRangeException(nameof(intervalMinutes));
        if (due > now) return due;
        var interval = TimeSpan.FromMinutes(intervalMinutes);
        var count = (now - due).Ticks / interval.Ticks + 1;
        return due.AddTicks(checked(interval.Ticks * count));
    }
}
