using System.Collections.Concurrent;

namespace WindgrassBPA.Web;

public sealed record AiConnectionResult(bool Connected, DateTimeOffset CheckedAt, string? Error);

// Web-side monitor: tests the selected local AI profile every 5 minutes and keeps the latest result per profile.
public sealed class AiConnectionMonitor(IServiceScopeFactory scopes, ILogger<AiConnectionMonitor> logger) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private readonly ConcurrentDictionary<Guid, AiConnectionResult> results = new();
    public event Action? Changed;

    public AiConnectionResult? Get(Guid profileId) => results.TryGetValue(profileId, out var result) ? result : null;

    public void Record(Guid profileId, bool connected, string? error)
    {
        results[profileId] = new(connected, DateTimeOffset.UtcNow, error);
        Changed?.Invoke();
    }

    public async Task<AiConnectionResult> CheckLocalAsync(AiProfileInfo profile, CancellationToken token = default)
    {
        using var scope = scopes.CreateScope();
        var client = scope.ServiceProvider.GetRequiredService<AiAssistantClient>();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try { await client.CheckLocalConnectionAsync(profile, timeout.Token); Record(profile.Id, true, null); }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidOperationException
            or ArgumentException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException)
        {
            if (token.IsCancellationRequested) throw;
            logger.LogWarning("AI connection check failed for {ProfileId} ({ErrorType}).", profile.Id, ex.GetType().Name);
            Record(profile.Id, false, ex is OperationCanceledException ? "Timed out." : ex.Message);
        }
        return results[profile.Id];
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken); } catch (OperationCanceledException) { return; }
        using var timer = new PeriodicTimer(Interval);
        do
        {
            try
            {
                using var scope = scopes.CreateScope();
                var profiles = scope.ServiceProvider.GetRequiredService<AiAssistantProfileService>();
                var activeId = await profiles.GetInsightProfileIdAsync();
                var profile = activeId is null ? null : (await profiles.GetAsync()).SingleOrDefault(p => p.Id == activeId && p.Location == "Local");
                if (profile is not null) await CheckLocalAsync(profile, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException)
            { logger.LogWarning("AI connection monitor could not load the profile ({ErrorType}).", ex.GetType().Name); }
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken token)
    {
        try { return await timer.WaitForNextTickAsync(token); } catch (OperationCanceledException) { return false; }
    }
}
