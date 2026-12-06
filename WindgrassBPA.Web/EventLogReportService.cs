using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Core.Validation;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record EventLogEntry(string Controller, string LogName, int EventId, long? RecordId,
    DateTimeOffset? TimeCreatedUtc, string? Provider, string? Message, string Xml);
public sealed record EventLogRunSummary(Guid Id, string ReportName, string Status, DateTimeOffset QueuedAtUtc, DateTimeOffset? CompletedAtUtc);

public sealed class EventLogReportService(
    IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domainConfiguration)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<string?> GetCredentialAccountAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.EventLogCredentials.AsNoTracking().Where(c => c.Id == 1).Select(c => c.Account).SingleOrDefaultAsync(token);
    }

    public async Task SaveCredentialAsync(string account, string password, CancellationToken token = default)
    {
        account = account.Trim();
        var parts = account.Split('\\');
        if (parts.Length != 2 || parts.Any(string.IsNullOrWhiteSpace) || account.Length > 256 || account.Any(char.IsControl))
            throw new ArgumentException("Enter the account as DOMAIN\\username.");
        if (string.IsNullOrEmpty(password) || password.Length > 4096)
            throw new ArgumentException("Enter a password of up to 4096 characters.");
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Credential protection requires Windows.");
        var bytes = Encoding.UTF8.GetBytes(password);
        string encrypted;
        try { encrypted = Convert.ToBase64String(ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        await using var db = await Factory.CreateDbContextAsync(token);
        if (await db.EventLogCredentials.AsNoTracking().AnyAsync(c => c.Id == 1, token))
            await db.EventLogCredentials.Where(c => c.Id == 1).ExecuteUpdateAsync(
                setters => setters.SetProperty(c => c.Account, account).SetProperty(c => c.ProtectedPassword, encrypted), token);
        else
        {
            db.EventLogCredentials.Add(new EventLogCredential { Id = 1, Account = account, ProtectedPassword = encrypted });
            await db.SaveChangesAsync(token);
        }
    }

    public async Task<List<string>> GetControllersAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        return await GetControllersAsync(db, domain.Id, token);
    }

    public async Task<List<EventLogReport>> GetReportsAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        return await db.EventLogReports.AsNoTracking().Where(r => r.DomainId == domain.Id).OrderBy(r => r.Name).ToListAsync(token);
    }

    public async Task<List<EventLogRunSummary>> GetRunsAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        return await db.EventLogRuns.AsNoTracking().Where(r => r.DomainId == domain.Id)
            .OrderByDescending(r => r.QueuedAtUtc)
            .Select(r => new EventLogRunSummary(r.Id, r.ReportName, r.Status, r.QueuedAtUtc, r.CompletedAtUtc))
            .ToListAsync(token);
    }

    public async Task<EventLogRun> GetRunAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        return await db.EventLogRuns.AsNoTracking().SingleOrDefaultAsync(r => r.Id == id && r.DomainId == domain.Id, token)
            ?? throw new InvalidOperationException("The event-log run no longer exists.");
    }

    public async Task SaveReportAsync(Guid? id, string name, IEnumerable<string> controllers, string logName,
        string eventIds, string timeframe, CancellationToken token = default, bool emailOnCompletion = false)
    {
        name = name.Trim();
        if (name.Length is 0 or > 200) throw new ArgumentException("Enter a report name of up to 200 characters.");
        var ids = ParseEventIds(eventIds);
        if (logName is not ("Security" or "System" or "Application")) throw new ArgumentException("Select a supported event log.");
        _ = StartTime(timeframe, DateTimeOffset.UtcNow);
        var selected = controllers.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        if (emailOnCompletion && !await db.SmtpSettings.AnyAsync(s => s.Id == 1 && s.Host != "", token))
            throw new InvalidOperationException("Configure SMTP before enabling report email.");
        var discovered = await GetControllersAsync(db, domain.Id, token);
        if (selected.Length == 0 || selected.Any(host => !discovered.Contains(host, StringComparer.OrdinalIgnoreCase)))
            throw new ArgumentException("Select one or more discovered domain controllers.");
        var report = id.HasValue
            ? await db.EventLogReports.SingleOrDefaultAsync(r => r.Id == id && r.DomainId == domain.Id, token)
                ?? throw new InvalidOperationException("The saved report no longer exists.")
            : new EventLogReport { DomainId = domain.Id, Name = name, ControllersJson = "", LogName = logName, EventIds = "", Timeframe = timeframe };
        report.Name = name;
        report.ControllersJson = JsonSerializer.Serialize(selected);
        report.LogName = logName;
        report.EventIds = string.Join(",", ids);
        report.Timeframe = timeframe;
        report.EmailOnCompletion = emailOnCompletion;
        if (!id.HasValue) db.EventLogReports.Add(report);
        await db.SaveChangesAsync(token);
    }

    public async Task DeleteReportAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        var report = await db.EventLogReports.SingleOrDefaultAsync(r => r.Id == id && r.DomainId == domain.Id, token)
            ?? throw new InvalidOperationException("The saved report no longer exists.");
        var schedule = await db.TaskSchedules.SingleOrDefaultAsync(s => s.Id == ScheduleService.Key(domain.Id, id), token);
        if (schedule is not null) db.TaskSchedules.Remove(schedule);
        db.EventLogReports.Remove(report);
        await db.SaveChangesAsync(token);
    }

    public async Task QueueAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domain = await RequireDomainAsync(db, token);
        var report = await db.EventLogReports.AsNoTracking().SingleOrDefaultAsync(r => r.Id == id && r.DomainId == domain.Id, token)
            ?? throw new InvalidOperationException("The saved report no longer exists.");
        if (!await db.EventLogCredentials.AsNoTracking().AnyAsync(c => c.Id == 1, token))
            throw new InvalidOperationException("Save an event-log account and password before running a report.");
        var controllers = JsonSerializer.Deserialize<string[]>(report.ControllersJson) ?? throw new InvalidOperationException("The saved controller list is invalid.");
        var discovered = await GetControllersAsync(db, domain.Id, token);
        if (controllers.Length == 0 || controllers.Any(c => !discovered.Contains(c, StringComparer.OrdinalIgnoreCase)))
            throw new InvalidOperationException("A selected controller is no longer in the discovered list. Edit the report.");
        db.EventLogRuns.Add(new EventLogRun
        {
            DomainId = domain.Id, ReportId = report.Id, ReportName = report.Name, ControllersJson = report.ControllersJson,
            LogName = report.LogName, EventIds = report.EventIds, Timeframe = report.Timeframe, EmailOnCompletion = report.EmailOnCompletion
        });
        await db.SaveChangesAsync(token);
    }

    public static int[] ParseEventIds(string text)
    {
        if (text.Length > 1000) throw new ArgumentException("The event ID filter is too long.");
        if (string.IsNullOrWhiteSpace(text)) return [];
        var ids = new List<int>();
        foreach (var value in text.Split(','))
        {
            if (!int.TryParse(value.Trim(), out var id) || id is < 0 or > 65535)
                throw new ArgumentException("Event IDs must be comma-separated numbers from 0 to 65535.");
            ids.Add(id);
        }
        return ids.Distinct().Order().ToArray();
    }

    public static DateTimeOffset StartTime(string timeframe, DateTimeOffset now) => timeframe switch
    {
        "1h" => now.AddHours(-1), "3h" => now.AddHours(-3), "6h" => now.AddHours(-6),
        "9h" => now.AddHours(-9), "12h" => now.AddHours(-12), "1d" => now.AddDays(-1),
        "1w" => now.AddDays(-7), "1m" => now.AddMonths(-1),
        _ => throw new ArgumentException("Select a supported timeframe.")
    };

    private async Task<Domain> RequireDomainAsync(WindgrassBPADbContext db, CancellationToken token)
    {
        var name = await domainConfiguration.GetAsync(token) ?? throw new InvalidOperationException("The host domain is unavailable.");
        return await db.Domains.AsNoTracking().SingleOrDefaultAsync(d => d.DnsRoot == name, token)
            ?? throw new InvalidOperationException("Run discovery before configuring event reports.");
    }

    private static async Task<List<string>> GetControllersAsync(WindgrassBPADbContext db, Guid domainId, CancellationToken token)
    {
        var snapshot = await db.DiscoveryModuleSnapshots.AsNoTracking().SingleOrDefaultAsync(
            s => s.DomainId == domainId && s.Module == nameof(PowerShellDiscoveryCommand.DomainControllers), token);
        if (snapshot?.LastSuccessAtUtc is null || snapshot.DataJson is null) return [];
        var items = JsonSerializer.Deserialize<List<DiscoveryItem>>(snapshot.DataJson,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
            ?? throw new InvalidOperationException("The discovered controller list is invalid.");
        return items.Select(i => i.Name).Where(DnsDomainName.IsValid).Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase).ToList();
    }
}
