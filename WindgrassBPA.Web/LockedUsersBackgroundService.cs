using System.Text.Json;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Discovery.PowerShell;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed class LockedUsersBackgroundService(
    IServiceScopeFactory scopes, IReadOnlyPowerShellDiscoveryExecutor executor,
    ILogger<LockedUsersBackgroundService> logger) : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private sealed record SourceResult(string Name, string? Source, string? Caller, string? Gap);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var name = await scope.ServiceProvider.GetRequiredService<DomainConfiguration>().GetAsync(stoppingToken);
                var database = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                var domain = await database.Domains.SingleOrDefaultAsync(d => d.DnsRoot == name, stoppingToken);
                if (domain is not null)
                {
                    var module = nameof(PowerShellDiscoveryCommand.LockedUsers);
                    var snapshot = await database.DiscoveryModuleSnapshots.FindAsync([domain.Id, module], stoppingToken);
                    if (snapshot is null)
                    {
                        snapshot = new DiscoveryModuleSnapshot { DomainId = domain.Id, Module = module };
                        database.DiscoveryModuleSnapshots.Add(snapshot);
                    }
                    snapshot.LastAttemptAtUtc = DateTimeOffset.UtcNow;
                    try
                    {
                        var json = await executor.ExecuteAsync(PowerShellDiscoveryCommand.LockedUsers, domain.DnsRoot, stoppingToken);
                        var users = JsonSerializer.Deserialize<List<DiscoveryItem>>(json, JsonOptions)
                            ?? throw new InvalidOperationException("The locked-user response was invalid.");
                        if (users.Any(item => string.IsNullOrWhiteSpace(item.Name)))
                            throw new InvalidOperationException("The locked-user response contained an unnamed account.");
                        var previous = snapshot.LastSuccessAtUtc is null || snapshot.DataJson is null
                            ? [] : JsonSerializer.Deserialize<List<DiscoveryItem>>(snapshot.DataJson, JsonOptions)
                                ?? throw new InvalidOperationException("The previous locked-user snapshot is invalid.");
                        var oldByName = previous.DistinctBy(u => u.Name, StringComparer.OrdinalIgnoreCase)
                            .ToDictionary(u => u.Name, StringComparer.OrdinalIgnoreCase);
                        users = users.Select(user => oldByName.TryGetValue(user.Name, out var old) &&
                            string.Equals(user.Related, old.Related, StringComparison.OrdinalIgnoreCase)
                            ? user with { LockoutSource = old.LockoutSource, LockoutSourceStatus = old.LockoutSourceStatus,
                                LockoutSourceAttempts = old.LockoutSourceAttempts } : user).ToList();
                        await FindSourcesAsync(users, domain.DnsRoot, stoppingToken);
                        var settings = await database.SmtpSettings.AsNoTracking().Where(s => s.Id == 1)
                            .Select(s => new { s.LockedAccounts, s.Recipients, s.AlertWebhookId }).SingleOrDefaultAsync(stoppingToken);
                        var route = settings is null ? null
                            : await AlertRouting.ResolveAsync(database, settings.AlertWebhookId, settings.Recipients, stoppingToken);
                        if (settings is not null && route is not null)
                        {
                            var watched = settings.LockedAccounts.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                                .ToHashSet(StringComparer.OrdinalIgnoreCase);
                            var oldNames = previous.Select(u => u.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                            foreach (var user in users.Where(u => watched.Contains(u.Name) && !oldNames.Contains(u.Name))
                                .DistinctBy(u => u.Name, StringComparer.OrdinalIgnoreCase))
                                database.EmailDeliveries.Add(new EmailDelivery
                                {
                                    Subject = $"WindgrassBPA lockout: {user.Name}", Recipients = route.Value.Recipients, WebhookId = route.Value.WebhookId,
                                    Body = $"Account {user.Name} was detected locked at {DateTimeOffset.UtcNow:O}.\n",
                                    LockAccount = user.Name, LockSinceUtc = snapshot.LastSuccessAtUtc
                                });
                        }
                        snapshot.DataJson = JsonSerializer.Serialize(users);
                        snapshot.LastSuccessAtUtc = DateTimeOffset.UtcNow;
                        snapshot.Error = null;
                    }
                    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { throw; }
                    catch (Exception ex) when (ex is InvalidOperationException or JsonException or IOException or System.ComponentModel.Win32Exception)
                    {
                        logger.LogWarning(ex, "Locked-user refresh failed.");
                        snapshot.Error = ex.Message.Length > 2000 ? ex.Message[..2000] : ex.Message;
                    }
                    await database.SaveChangesAsync(stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                logger.LogError(ex, "Could not refresh locked users.");
            }
            try { if (!await timer.WaitForNextTickAsync(stoppingToken)) break; }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
        }
    }

    private async Task FindSourcesAsync(List<DiscoveryItem> users, string domain, CancellationToken token)
    {
        var pending = users.Where(u => u.LockoutSource is null && u.LockoutSourceAttempts < 5)
            .Select(u => u.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (pending.Count == 0) return;
        Dictionary<string, SourceResult>? results = null;
        string? failure = null;
        try
        {
            DiscoveryRunContext.SetLockedAccounts(pending.ToArray());
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(30));
            var json = await executor.ExecuteAsync(PowerShellDiscoveryCommand.LockedUserSources, domain, timeout.Token);
            var parsed = JsonSerializer.Deserialize<List<SourceResult>>(json, JsonOptions)
                ?? throw new InvalidOperationException("The lockout source response was invalid.");
            results = parsed.ToDictionary(r => r.Name, StringComparer.OrdinalIgnoreCase);
            if (pending.Any(name => !results.ContainsKey(name)))
                throw new InvalidOperationException("The lockout source response omitted accounts.");
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            logger.LogWarning("PDC lockout source lookup timed out.");
            results = null;
            failure = "The PDC Security log search timed out after 30 seconds.";
        }
        catch (Exception ex) when (ex is InvalidOperationException or JsonException or IOException or System.ComponentModel.Win32Exception or ArgumentException)
        {
            logger.LogWarning(ex, "PDC lockout source lookup failed.");
            results = null;
            failure = ex.Message.Length > 500 ? ex.Message[..500] : ex.Message;
        }
        finally { DiscoveryRunContext.SetLockedAccounts(null); }
        for (var i = 0; i < users.Count; i++)
        {
            var user = users[i];
            if (!pending.Contains(user.Name)) continue;
            var attempt = user.LockoutSourceAttempts + 1;
            var result = results?.GetValueOrDefault(user.Name);
            var status = failure is not null ? $"PDC Security log search failed: {failure}" :
                result?.Caller is { Length: > 0 } caller ? $"Lockout caller computer: {caller}." : "No source found in the PDC Security log.";
            if (result?.Gap is { Length: > 0 } gap) status += " " + gap;
            var source = string.IsNullOrWhiteSpace(result?.Source) ? null : result.Source;
            status += source is not null ? "" : $" Search {attempt} of 5.";
            users[i] = user with { LockoutSource = source, LockoutSourceStatus = status, LockoutSourceAttempts = attempt };
        }
    }
}
