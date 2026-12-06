using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public static class WebhookKinds
{
    public static readonly string[] All = ["Discord", "Mattermost", "Telegram", "Matrix", "Signal", "Slack", "Teams"];
    // These kinds are configured with a single secret webhook URL.
    public static bool UsesWebhookUrl(string kind) => kind is "Discord" or "Mattermost" or "Slack" or "Teams";
    public static string SecretLabel(string kind) => kind switch
    {
        "Telegram" => "Bot token", "Matrix" => "Access token", "Signal" => "API token (optional)", _ => "Webhook URL"
    };
}

public sealed record WebhookSummary(Guid Id, string Kind, string Name, bool Enabled, string Url, string Target,
    string Sender, bool HasSecret);

public interface IWebhookSender
{
    Task SendAsync(WebhookEndpoint endpoint, string subject, string body, CancellationToken token);
}

public sealed class WebhookSender : IWebhookSender
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(10) }) { Timeout = TimeSpan.FromSeconds(30) };

    public async Task SendAsync(WebhookEndpoint endpoint, string subject, string body, CancellationToken token)
    {
        var secret = Unprotect(endpoint.ProtectedSecret);
        var text = $"{subject}\n{body}".Trim();
        if (text.Length > 1900) text = text[..1899] + "…";
        using var request = Build(endpoint, secret, text);
        try
        {
            using var response = await Client.SendAsync(request, token);
            if (!response.IsSuccessStatusCode)
                throw new InvalidOperationException($"{endpoint.Kind} returned HTTP {(int)response.StatusCode}.");
        }
        catch (HttpRequestException ex) { throw new InvalidOperationException($"{endpoint.Kind} request failed ({ex.HttpRequestError})."); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { throw new TimeoutException($"{endpoint.Kind} did not respond in time."); }
    }

    private static HttpRequestMessage Build(WebhookEndpoint endpoint, string? secret, string text)
    {
        switch (endpoint.Kind)
        {
            case "Discord":
                return Json(HttpMethod.Post, RequireUri(secret, "webhook URL"), new { content = text });
            case "Mattermost":
            case "Slack":
                return Json(HttpMethod.Post, RequireUri(secret, "webhook URL"), new { text });
            case "Teams":
                return Json(HttpMethod.Post, RequireUri(secret, "webhook URL"), new
                {
                    type = "message",
                    attachments = new[] { new { contentType = "application/vnd.microsoft.card.adaptive", content = new
                    {
                        type = "AdaptiveCard", version = "1.4",
                        body = new[] { new { type = "TextBlock", text, wrap = true } }
                    } } }
                });
            case "Telegram":
                if (string.IsNullOrEmpty(secret)) throw new InvalidOperationException("The Telegram bot token is missing.");
                return Json(HttpMethod.Post, new Uri($"https://api.telegram.org/bot{secret}/sendMessage"),
                    new { chat_id = endpoint.Target, text });
            case "Matrix":
            {
                if (string.IsNullOrEmpty(secret)) throw new InvalidOperationException("The Matrix access token is missing.");
                var uri = new Uri($"{RequireUri(endpoint.Url, "homeserver URL").ToString().TrimEnd('/')}/_matrix/client/v3/rooms/" +
                    $"{Uri.EscapeDataString(endpoint.Target)}/send/m.room.message/{Guid.NewGuid():N}");
                var request = Json(HttpMethod.Put, uri, new { msgtype = "m.text", body = text });
                request.Headers.Authorization = new("Bearer", secret);
                return request;
            }
            case "Signal":
            {
                var uri = new Uri($"{RequireUri(endpoint.Url, "API URL").ToString().TrimEnd('/')}/v2/send");
                var request = Json(HttpMethod.Post, uri, new { message = text, number = endpoint.Sender, recipients = new[] { endpoint.Target } });
                if (!string.IsNullOrEmpty(secret)) request.Headers.Authorization = new("Bearer", secret);
                return request;
            }
            default:
                throw new InvalidOperationException("The webhook type is not supported.");
        }
    }

    private static HttpRequestMessage Json(HttpMethod method, Uri uri, object payload) =>
        new(method, uri) { Content = JsonContent.Create(payload) };

    internal static Uri RequireUri(string? value, string what) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https"
            ? uri : throw new InvalidOperationException($"The {what} is missing or invalid.");

    private static string? Unprotect(string? protectedValue)
    {
        if (string.IsNullOrEmpty(protectedValue)) return null;
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Webhook secrets require Windows.");
        var bytes = ProtectedData.Unprotect(Convert.FromBase64String(protectedValue), null, DataProtectionScope.LocalMachine);
        try { return Encoding.UTF8.GetString(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}

public static class AlertRouting
{
    // Alerts go to the chosen webhook when it is enabled, otherwise to the SMTP recipients if any.
    public static async Task<(Guid? WebhookId, string Recipients)?> ResolveAsync(WindgrassBPADbContext db,
        Guid? webhookId, string recipients, CancellationToken token)
    {
        if (webhookId is Guid id && await db.WebhookEndpoints.AsNoTracking().AnyAsync(w => w.Id == id && w.Enabled, token))
            return (id, "webhook");
        return string.IsNullOrWhiteSpace(recipients) ? null : (null, recipients);
    }
}

public sealed class WebhookService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<List<WebhookSummary>> ListAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.WebhookEndpoints.AsNoTracking().OrderBy(w => w.Kind).ThenBy(w => w.Name)
            .Select(w => new WebhookSummary(w.Id, w.Kind, w.Name, w.Enabled, w.Url, w.Target, w.Sender, w.HasSecret))
            .ToListAsync(token);
    }

    public async Task<WebhookSummary> CreateAsync(string kind, CancellationToken token = default)
    {
        if (!WebhookKinds.All.Contains(kind)) throw new ArgumentException("Choose a supported webhook type.");
        await using var db = await Factory.CreateDbContextAsync(token);
        var entity = new WebhookEndpoint { Kind = kind, Name = await UniqueNameAsync(db, $"{kind} - New", token) };
        db.WebhookEndpoints.Add(entity);
        await db.SaveChangesAsync(token);
        return new(entity.Id, kind, entity.Name, false, "", "", "", false);
    }

    // The secret is deliberately not copied: the web account cannot read it, and a duplicate normally targets another room.
    public async Task<WebhookSummary> DuplicateAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var source = await db.WebhookEndpoints.AsNoTracking().Where(w => w.Id == id)
            .Select(w => new { w.Kind, w.Name, w.Url, w.Target, w.Sender }).SingleOrDefaultAsync(token)
            ?? throw new ArgumentException("The webhook no longer exists.");
        var name = await UniqueNameAsync(db, $"{source.Name} (copy)", token);
        var entity = new WebhookEndpoint { Kind = source.Kind, Name = name, Url = source.Url, Target = source.Target, Sender = source.Sender };
        db.WebhookEndpoints.Add(entity);
        await db.SaveChangesAsync(token);
        return new(entity.Id, entity.Kind, name, false, entity.Url, entity.Target, entity.Sender, false);
    }

    public async Task SaveAsync(WebhookSummary hook, string? secret, CancellationToken token = default)
    {
        var name = hook.Name.Trim();
        if (name.Length is 0 or > 100 || name.Any(char.IsControl)) throw new ArgumentException("Enter a name of up to 100 characters.");
        if (!WebhookKinds.All.Contains(hook.Kind)) throw new ArgumentException("The webhook type is not supported.");
        var url = hook.Url.Trim(); var target = hook.Target.Trim(); var sender = hook.Sender.Trim();
        secret = string.IsNullOrWhiteSpace(secret) ? null : secret.Trim();
        if (url.Length > 2000 || target.Length > 200 || sender.Length > 200 || secret?.Length > 4000)
            throw new ArgumentException("A value is too long.");
        if (url.Length > 0 && !(Uri.TryCreate(url, UriKind.Absolute, out var parsed) && parsed.Scheme is "http" or "https"))
            throw new ArgumentException("Enter a valid http or https address.");
        if (secret is not null && WebhookKinds.UsesWebhookUrl(hook.Kind) &&
            !(Uri.TryCreate(secret, UriKind.Absolute, out var hookUri) && hookUri.Scheme is "http" or "https"))
            throw new ArgumentException("Enter a valid webhook URL.");
        if (hook.Enabled)
        {
            var hasSecret = hook.HasSecret || secret is not null;
            var missing = hook.Kind switch
            {
                "Telegram" => !hasSecret || target.Length == 0,
                "Matrix" => !hasSecret || url.Length == 0 || target.Length == 0,
                "Signal" => url.Length == 0 || sender.Length == 0 || target.Length == 0,
                _ => !hasSecret
            };
            if (missing) throw new ArgumentException($"Complete the {hook.Kind} settings before enabling this webhook.");
        }
        string? encrypted = null;
        if (secret is not null)
        {
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Credential protection requires Windows.");
            var bytes = Encoding.UTF8.GetBytes(secret);
            try { encrypted = Convert.ToBase64String(ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine)); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        await using var db = await Factory.CreateDbContextAsync(token);
        if (await db.WebhookEndpoints.AsNoTracking().AnyAsync(w => w.Id != hook.Id && w.Name == name, token))
            throw new ArgumentException("Another webhook already uses that name.");
        var now = DateTimeOffset.UtcNow;
        try
        {
            var update = db.WebhookEndpoints.Where(w => w.Id == hook.Id);
            var changed = encrypted is null
                ? await update.ExecuteUpdateAsync(s => s.SetProperty(w => w.Name, name).SetProperty(w => w.Enabled, hook.Enabled)
                    .SetProperty(w => w.Url, url).SetProperty(w => w.Target, target).SetProperty(w => w.Sender, sender)
                    .SetProperty(w => w.UpdatedAtUtc, now), token)
                : await update.ExecuteUpdateAsync(s => s.SetProperty(w => w.Name, name).SetProperty(w => w.Enabled, hook.Enabled)
                    .SetProperty(w => w.Url, url).SetProperty(w => w.Target, target).SetProperty(w => w.Sender, sender)
                    .SetProperty(w => w.ProtectedSecret, encrypted).SetProperty(w => w.HasSecret, true)
                    .SetProperty(w => w.UpdatedAtUtc, now), token);
            if (changed != 1) throw new ArgumentException("The webhook no longer exists.");
        }
        catch (DbUpdateException) { throw new ArgumentException("Another webhook already uses that name."); }
        catch (Microsoft.Data.SqlClient.SqlException ex) when (ex.Number is 2601 or 2627)
        { throw new ArgumentException("Another webhook already uses that name."); }
    }

    public async Task DeleteAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        await db.SmtpSettings.Where(s => s.AlertWebhookId == id)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.AlertWebhookId, (Guid?)null), token);
        await db.WebhookEndpoints.Where(w => w.Id == id).ExecuteDeleteAsync(token);
    }

    public async Task QueueTestAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var name = await db.WebhookEndpoints.AsNoTracking().Where(w => w.Id == id).Select(w => w.Name).SingleOrDefaultAsync(token)
            ?? throw new ArgumentException("The webhook no longer exists.");
        db.EmailDeliveries.Add(new EmailDelivery { Subject = $"WindgrassBPA webhook test: {name}",
            Body = "Test message from Windgrass BPA.", Recipients = "webhook", WebhookId = id });
        await db.SaveChangesAsync(token);
    }

    private static async Task<string> UniqueNameAsync(WindgrassBPADbContext db, string baseName, CancellationToken token)
    {
        var existing = (await db.WebhookEndpoints.AsNoTracking().Select(w => w.Name).ToListAsync(token))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (baseName.Length > 90) baseName = baseName[..90];
        var name = baseName;
        for (var i = 2; existing.Contains(name); i++) name = $"{baseName} {i}";
        return name;
    }
}
