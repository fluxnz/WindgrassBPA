using System.Net;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using System.Diagnostics.Eventing.Reader;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public interface ISmtpSender
{
    Task SendAsync(SmtpSettings settings, EmailDelivery delivery, CancellationToken token);
}

public sealed class SmtpSender : ISmtpSender
{
    public async Task SendAsync(SmtpSettings settings, EmailDelivery delivery, CancellationToken token)
    {
        using var message = new MailMessage { From = new MailAddress(settings.FromAddress),
            Subject = delivery.Subject, Body = delivery.Body, BodyEncoding = Encoding.UTF8, SubjectEncoding = Encoding.UTF8 };
        foreach (var address in delivery.Recipients.Split(',')) message.To.Add(address);
        using var client = new SmtpClient(settings.Host, settings.Port) { EnableSsl = settings.UseTls, Timeout = 30000 };
        byte[]? secret = null;
        try
        {
            if (settings.UserName is not null)
            {
                if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("SMTP credentials require Windows.");
                if (settings.ProtectedPassword is null) throw new InvalidOperationException("The SMTP password is missing.");
                secret = ProtectedData.Unprotect(Convert.FromBase64String(settings.ProtectedPassword), null, DataProtectionScope.LocalMachine);
                client.Credentials = new NetworkCredential(settings.UserName, Encoding.UTF8.GetString(secret));
            }
            await client.SendMailAsync(message, token).WaitAsync(TimeSpan.FromSeconds(30), token);
        }
        finally { if (secret is not null) CryptographicOperations.ZeroMemory(secret); }
    }
}

public sealed class SmtpDeliveryBackgroundService(IServiceScopeFactory scopes, ISmtpSender sender,
    ILogger<SmtpDeliveryBackgroundService> logger, IWebhookSender? webhookSender = null) : BackgroundService
{
    private readonly IWebhookSender webhooks = webhookSender ?? new WebhookSender();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                await db.EmailDeliveries.Where(d => d.Status == "Sending").ExecuteUpdateAsync(s =>
                    s.SetProperty(d => d.Status, "Pending").SetProperty(d => d.NextAttemptAtUtc, DateTimeOffset.UtcNow)
                        .SetProperty(d => d.Error, "The service stopped during delivery; a retry may result in a duplicate."), stoppingToken);
                break;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { return; }
            catch (Exception ex) { logger.LogError(ex, "Could not recover interrupted email deliveries."); await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); }
        }
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<WindgrassBPADbContext>();
                var delivery = await db.EmailDeliveries.Where(d => d.Status == "Pending" && d.NextAttemptAtUtc <= DateTimeOffset.UtcNow)
                    .OrderBy(d => d.NextAttemptAtUtc).FirstOrDefaultAsync(stoppingToken);
                if (delivery is null) { await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken); continue; }
                await ProcessAsync(db, delivery, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex) { logger.LogError(ex, "Email delivery processing failed."); await Task.Delay(TimeSpan.FromSeconds(15), stoppingToken); }
        }
    }

    internal async Task ProcessAsync(WindgrassBPADbContext db, EmailDelivery delivery, CancellationToken token)
    {
        delivery.Status = "Sending";
        delivery.Attempts++;
        await db.SaveChangesAsync(token);
        try
        {
            SmtpSettings? settings = null;
            WebhookEndpoint? endpoint = null;
            if (delivery.WebhookId is Guid hookId)
                endpoint = await db.WebhookEndpoints.AsNoTracking().SingleOrDefaultAsync(w => w.Id == hookId && w.Enabled, token)
                    ?? throw new InvalidOperationException("The webhook is missing or disabled.");
            else
                settings = await db.SmtpSettings.AsNoTracking().SingleOrDefaultAsync(s => s.Id == 1 && s.Host != "", token)
                    ?? throw new InvalidOperationException("SMTP settings are not configured.");
            var originalBody = delivery.Body;
            try
            {
                if (delivery.LockAccount is not null)
                    delivery.Body += await FindLockoutSourceAsync(db, delivery, token);
                if (endpoint is not null) await webhooks.SendAsync(endpoint, delivery.Subject, delivery.Body, token);
                else await sender.SendAsync(settings!, delivery, token);
            }
            finally { delivery.Body = originalBody; }
            delivery.Status = "Sent";
            delivery.SentAtUtc = DateTimeOffset.UtcNow;
            delivery.Error = null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is SmtpException or IOException or TimeoutException or InvalidOperationException or
            CryptographicException or FormatException or ArgumentException or PlatformNotSupportedException)
        {
            logger.LogWarning("Delivery {DeliveryId} failed ({ErrorType}).", delivery.Id, ex.GetType().Name);
            delivery.Error = delivery.WebhookId is not null
                ? $"Webhook delivery failed: {(ex is InvalidOperationException or TimeoutException ? ex.Message : ex.GetType().Name)}"
                : ex is SmtpException smtp ? $"SMTP delivery failed: {smtp.StatusCode}." :
                $"SMTP delivery failed: {ex.GetType().Name}. Check the server and credentials.";
            delivery.Status = delivery.Attempts >= 5 ? "Failed" : "Pending";
            delivery.NextAttemptAtUtc = DateTimeOffset.UtcNow.AddMinutes(Math.Pow(2, delivery.Attempts - 1));
        }
        await db.SaveChangesAsync(token);
    }

    private async Task<string> FindLockoutSourceAsync(WindgrassBPADbContext db, EmailDelivery delivery, CancellationToken token)
    {
        var credential = await db.EventLogCredentials.AsNoTracking().SingleOrDefaultAsync(c => c.Id == 1, token);
        if (credential is null) return "Source machine: unavailable (event-log credentials are not configured).";
        using var scope = scopes.CreateScope();
        var reports = scope.ServiceProvider.GetRequiredService<EventLogReportService>();
        var collector = scope.ServiceProvider.GetRequiredService<IEventLogCollector>();
        List<string> controllers;
        try { controllers = await reports.GetControllersAsync(token); }
        catch (Exception ex) when (ex is Microsoft.Data.SqlClient.SqlException or InvalidOperationException or System.Text.Json.JsonException)
        { logger.LogWarning(ex, "Could not load controllers for lockout source lookup."); return "Source machine: unavailable (controller list unavailable)."; }
        var now = delivery.CreatedAtUtc.AddMinutes(2);
        var from = delivery.LockSinceUtc ?? delivery.CreatedAtUtc.AddHours(-1);
        if (from < delivery.CreatedAtUtc.AddDays(-1)) from = delivery.CreatedAtUtc.AddDays(-1);
        from = from.AddMinutes(-2);
        EventLogEntry? newest = null;
        string? machine = null;
        foreach (var controller in controllers)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(TimeSpan.FromSeconds(15));
                var events = await collector.ReadAsync(controller, "Security", [4740], from, now,
                    credential.Account, credential.ProtectedPassword, timeout.Token).WaitAsync(timeout.Token);
                foreach (var entry in events)
                {
                    var fields = XDocument.Parse(entry.Xml).Descendants().Where(e => e.Name.LocalName == "Data")
                        .Where(e => e.Attribute("Name") is not null).ToDictionary(e => e.Attribute("Name")!.Value, e => e.Value, StringComparer.OrdinalIgnoreCase);
                    if (fields.TryGetValue("TargetUserName", out var account) &&
                        string.Equals(account, delivery.LockAccount, StringComparison.OrdinalIgnoreCase) &&
                        fields.TryGetValue("CallerComputerName", out var caller) && !string.IsNullOrWhiteSpace(caller) &&
                        (newest is null || (entry.TimeCreatedUtc ?? DateTimeOffset.MinValue) > (newest.TimeCreatedUtc ?? DateTimeOffset.MinValue)))
                    { newest = entry; machine = caller; }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is OperationCanceledException or EventLogException or UnauthorizedAccessException or IOException or
                System.Security.SecurityException or CryptographicException or ArgumentException or InvalidOperationException or XmlException)
            { logger.LogWarning("Lockout source lookup on {Controller} failed ({ErrorType}).", controller, ex.GetType().Name); }
        }
        return machine is null ? "Source machine: unavailable (no matching event 4740 found)." :
            $"Possible source machine from event 4740: {machine} ({newest?.Controller}, {newest?.TimeCreatedUtc:O}).";
    }
}
