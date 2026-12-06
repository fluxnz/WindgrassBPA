using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public sealed class AutomatedQuestionService(IServiceProvider services, DatabaseConfigurationStatus status, DomainConfiguration domain)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    private async Task<Guid> DomainIdAsync(WindgrassBPADbContext db, CancellationToken token)
    {
        var name = (await domain.GetAsync(token))?.Trim().TrimEnd('.').ToLowerInvariant();
        if (string.IsNullOrEmpty(name)) throw new InvalidOperationException("The joined domain is unavailable.");
        return await db.Domains.Where(d => d.DnsRoot == name).Select(d => (Guid?)d.Id).SingleOrDefaultAsync(token)
            ?? throw new InvalidOperationException("Domain discovery has not started yet.");
    }

    public async Task<List<AutomatedQuestion>> ListAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domainId = await DomainIdAsync(db, token);
        return await db.AutomatedQuestions.AsNoTracking().Where(q => q.DomainId == domainId)
            .OrderBy(q => q.Question).ToListAsync(token);
    }

    public async Task SaveAsync(Guid? id, string question, Guid webhookId, int intervalMinutes, bool enabled, CancellationToken token = default)
    {
        question = (question ?? "").Trim();
        if (question.Length is 0 or > AskAiService.MaxQuestionLength)
            throw new ArgumentException($"Enter a question of up to {AskAiService.MaxQuestionLength} characters.");
        if (!ScheduleService.Intervals.Contains(intervalMinutes)) throw new ArgumentException("Select a supported interval.");
        await using var db = await Factory.CreateDbContextAsync(token);
        var domainId = await DomainIdAsync(db, token);
        if (!await db.WebhookEndpoints.AnyAsync(w => w.Id == webhookId && w.Enabled, token))
            throw new ArgumentException("Select an enabled webhook.");
        var next = DateTimeOffset.UtcNow.AddMinutes(intervalMinutes);
        if (id is null)
        {
            db.AutomatedQuestions.Add(new AutomatedQuestion { DomainId = domainId, Question = question,
                WebhookId = webhookId, IntervalMinutes = intervalMinutes, Enabled = enabled, NextRunAtUtc = next });
            await db.SaveChangesAsync(token);
        }
        else
        {
            var changed = await db.AutomatedQuestions.Where(q => q.Id == id && q.DomainId == domainId && !q.Running)
                .ExecuteUpdateAsync(s => s.SetProperty(q => q.Question, question).SetProperty(q => q.WebhookId, webhookId)
                    .SetProperty(q => q.IntervalMinutes, intervalMinutes).SetProperty(q => q.Enabled, enabled)
                    .SetProperty(q => q.NextRunAtUtc, next).SetProperty(q => q.LastError, (string?)null), token);
            if (changed != 1) throw new InvalidOperationException("The question is running or no longer exists.");
        }
    }

    public async Task DeleteAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var domainId = await DomainIdAsync(db, token);
        if (await db.AutomatedQuestions.Where(q => q.Id == id && q.DomainId == domainId && !q.Running).ExecuteDeleteAsync(token) != 1)
            throw new InvalidOperationException("The question is running or no longer exists.");
    }
}

public interface IAutomatedQuestionAnswerer
{
    Task<string> AskAsync(string question, CancellationToken token);
}

public sealed class AutomatedQuestionAnswerer(AskAiService ask) : IAutomatedQuestionAnswerer
{
    public Task<string> AskAsync(string question, CancellationToken token) => ask.AskAsync(question, token);
}

public sealed class AutomatedQuestionBackgroundService(IServiceScopeFactory scopes, ILogger<AutomatedQuestionBackgroundService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var recovered = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (!recovered)
                {
                    using var scope = scopes.CreateScope();
                    var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                    await db.AutomatedQuestions.Where(q => q.Running).ExecuteUpdateAsync(s => s
                        .SetProperty(q => q.Running, false)
                        .SetProperty(q => q.LastError, "The service stopped during this question; the next scheduled run will retry."), stoppingToken);
                    recovered = true;
                }
                if (!await ProcessNextAsync(stoppingToken)) await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                logger.LogError(ex, "Automated question processor failed.");
                recovered = false;
                await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken);
            }
        }
    }

    private async Task<bool> ProcessNextAsync(CancellationToken token)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
        var now = DateTimeOffset.UtcNow;
        var item = await db.AutomatedQuestions.AsNoTracking().Where(q => q.Enabled && !q.Running && q.NextRunAtUtc <= now)
            .OrderBy(q => q.NextRunAtUtc).FirstOrDefaultAsync(token);
        if (item is null) return false;
        if (await db.AutomatedQuestions.Where(q => q.Id == item.Id && q.Enabled && !q.Running && q.NextRunAtUtc == item.NextRunAtUtc)
            .ExecuteUpdateAsync(s => s.SetProperty(q => q.Running, true), token) != 1) return true;
        string? failure = null;
        string? answer = null;
        try
        {
            if (!ScheduleService.Intervals.Contains(item.IntervalMinutes))
                throw new InvalidOperationException("The schedule has an invalid interval and has been disabled.");
            var current = await scope.ServiceProvider.GetRequiredService<DomainConfiguration>().GetAsync(token);
            if (!await db.Domains.AnyAsync(d => d.Id == item.DomainId && d.DnsRoot == current, token))
                throw new InvalidOperationException("The question does not match the joined domain.");
            if (!await db.WebhookEndpoints.AnyAsync(w => w.Id == item.WebhookId && w.Enabled, token))
                throw new InvalidOperationException("The selected webhook is missing or disabled.");
            answer = await scope.ServiceProvider.GetRequiredService<IAutomatedQuestionAnswerer>().AskAsync(item.Question, token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Automated question {QuestionId} failed.", item.Id);
            failure = ex.Message.Length > 2000 ? ex.Message[..2000] : ex.Message;
        }
        var tracked = await db.AutomatedQuestions.SingleAsync(q => q.Id == item.Id && q.Running, token);
        tracked.Running = false;
        tracked.LastRunAtUtc = DateTimeOffset.UtcNow;
        tracked.LastError = failure;
        if (ScheduleService.Intervals.Contains(item.IntervalMinutes))
            tracked.NextRunAtUtc = ScheduleBackgroundService.NextRun(item.NextRunAtUtc, item.IntervalMinutes, tracked.LastRunAtUtc.Value);
        else tracked.Enabled = false;
        if (answer is not null)
            db.EmailDeliveries.Add(new EmailDelivery { Subject = "Windgrass BPA automated question",
                Body = $"Question: {item.Question}\n\nAnswer: {answer}", Recipients = "webhook", WebhookId = item.WebhookId });
        await db.SaveChangesAsync(token);
        return true;
    }
}
