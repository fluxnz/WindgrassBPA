using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record SmtpConfiguration(string Host, int Port, bool UseTls, string FromAddress,
    string Recipients, string? UserName, string LockedAccounts, string SensitiveGroups, Guid? AlertWebhookId = null)
{
    public bool Configured => Host.Length > 0;
}
public sealed record EmailDeliverySummary(Guid Id, string Subject, string Status, int Attempts,
    DateTimeOffset CreatedAtUtc, string? Error);

public sealed class SmtpReportingService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<SmtpConfiguration?> GetAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.SmtpSettings.AsNoTracking().Where(s => s.Id == 1)
            .Select(s => new SmtpConfiguration(s.Host, s.Port, s.UseTls, s.FromAddress, s.Recipients,
                s.UserName, s.LockedAccounts, s.SensitiveGroups, s.AlertWebhookId)).SingleOrDefaultAsync(token);
    }

    public async Task SaveAsync(SmtpConfiguration configuration, string? password, CancellationToken token = default)
    {
        var host = configuration.Host.Trim();
        if (Uri.CheckHostName(host) == UriHostNameType.Unknown || host.Length > 253 ||
            configuration.Port is < 1 or > 65535)
            throw new ArgumentException("Enter a valid SMTP host and port.");
        var from = ParseAddress(configuration.FromAddress);
        var recipients = ParseRecipients(configuration.Recipients);
        var user = string.IsNullOrWhiteSpace(configuration.UserName) ? null : configuration.UserName.Trim();
        if (user?.Length > 320 || user?.Any(char.IsControl) == true)
            throw new ArgumentException("The SMTP username is invalid.");
        if (user is not null && !configuration.UseTls)
            throw new ArgumentException("SMTP authentication requires STARTTLS.");
        if (password?.Length > 4096) throw new ArgumentException("The SMTP password is too long.");
        var accounts = NormalizeList(configuration.LockedAccounts);
        var groups = NormalizeList(configuration.SensitiveGroups);
        var old = await GetAsync(token);
        if (user is not null && string.IsNullOrEmpty(password) &&
            (old is null || !string.Equals(old.UserName, user, StringComparison.Ordinal) ||
             !string.Equals(old.Host, host, StringComparison.OrdinalIgnoreCase) || old.Port != configuration.Port))
            throw new ArgumentException("Enter the SMTP password when configuring or changing the server or username.");
        string? encrypted = null;
        if (!string.IsNullOrEmpty(password))
        {
            if (user is null) throw new ArgumentException("Enter an SMTP username when providing a password.");
            if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Credential protection requires Windows.");
            var bytes = Encoding.UTF8.GetBytes(password);
            try { encrypted = Convert.ToBase64String(ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine)); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        await using var db = await Factory.CreateDbContextAsync(token);
        if (old is null)
        {
            db.SmtpSettings.Add(new SmtpSettings { Id = 1, Host = host, Port = configuration.Port,
                UseTls = configuration.UseTls, FromAddress = from, Recipients = recipients, UserName = user,
                ProtectedPassword = encrypted, LockedAccounts = accounts, SensitiveGroups = groups,
                AlertWebhookId = configuration.AlertWebhookId });
            await db.SaveChangesAsync(token);
        }
        else
        {
            var update = db.SmtpSettings.Where(s => s.Id == 1);
            if (encrypted is not null || user is null)
                await update.ExecuteUpdateAsync(s => s.SetProperty(x => x.Host, host).SetProperty(x => x.Port, configuration.Port)
                    .SetProperty(x => x.UseTls, configuration.UseTls).SetProperty(x => x.FromAddress, from)
                    .SetProperty(x => x.Recipients, recipients).SetProperty(x => x.UserName, user)
                    .SetProperty(x => x.ProtectedPassword, encrypted).SetProperty(x => x.LockedAccounts, accounts)
                    .SetProperty(x => x.SensitiveGroups, groups), token);
            else
                await update.ExecuteUpdateAsync(s => s.SetProperty(x => x.Host, host).SetProperty(x => x.Port, configuration.Port)
                    .SetProperty(x => x.UseTls, configuration.UseTls).SetProperty(x => x.FromAddress, from)
                    .SetProperty(x => x.Recipients, recipients).SetProperty(x => x.UserName, user)
                    .SetProperty(x => x.LockedAccounts, accounts).SetProperty(x => x.SensitiveGroups, groups), token);
        }
    }

    // Alert settings can exist before SMTP is configured, so a webhook-only setup works; the row then has an empty host.
    public async Task SaveAlertsAsync(string lockedAccounts, string sensitiveGroups, Guid? webhookId, CancellationToken token = default)
    {
        var accounts = NormalizeList(lockedAccounts);
        var groups = NormalizeList(sensitiveGroups);
        await using var db = await Factory.CreateDbContextAsync(token);
        if (webhookId is Guid id && !await db.WebhookEndpoints.AsNoTracking().AnyAsync(w => w.Id == id && w.Enabled, token))
            throw new ArgumentException("Choose an enabled webhook for alerts.");
        if (!await db.SmtpSettings.AsNoTracking().AnyAsync(s => s.Id == 1, token))
            db.SmtpSettings.Add(new SmtpSettings { Id = 1, Host = "", Port = 587, UseTls = true, FromAddress = "", Recipients = "",
                LockedAccounts = accounts, SensitiveGroups = groups, AlertWebhookId = webhookId });
        else
            await db.SmtpSettings.Where(s => s.Id == 1).ExecuteUpdateAsync(s => s.SetProperty(x => x.LockedAccounts, accounts)
                .SetProperty(x => x.SensitiveGroups, groups).SetProperty(x => x.AlertWebhookId, webhookId), token);
        await db.SaveChangesAsync(token);
    }

    public async Task<List<EmailDeliverySummary>> RecentAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.EmailDeliveries.AsNoTracking().OrderByDescending(d => d.CreatedAtUtc).Take(100)
            .Select(d => new EmailDeliverySummary(d.Id, d.Subject, d.Status, d.Attempts, d.CreatedAtUtc, d.Error)).ToListAsync(token);
    }

    public async Task QueueTestAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var recipients = await db.SmtpSettings.AsNoTracking().Where(s => s.Id == 1 && s.Host != "").Select(s => s.Recipients)
            .SingleOrDefaultAsync(token) ?? throw new InvalidOperationException("Save SMTP settings first.");
        db.EmailDeliveries.Add(new EmailDelivery { Subject = "WindgrassBPA SMTP test", Body = "SMTP test from WindgrassBPA.", Recipients = recipients });
        await db.SaveChangesAsync(token);
    }

    public async Task RetryAsync(Guid id, CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var changed = await db.EmailDeliveries.Where(d => d.Id == id && d.Status == "Failed")
            .ExecuteUpdateAsync(s => s.SetProperty(d => d.Status, "Pending").SetProperty(d => d.Attempts, 0)
                .SetProperty(d => d.NextAttemptAtUtc, DateTimeOffset.UtcNow).SetProperty(d => d.Error, (string?)null), token);
        if (changed != 1) throw new InvalidOperationException("The failed delivery is no longer available.");
    }

    private static string ParseAddress(string value)
    {
        try
        {
            var address = new MailAddress(value.Trim());
            if (address.DisplayName.Length != 0 || !string.Equals(address.Address, value.Trim(), StringComparison.OrdinalIgnoreCase))
                throw new FormatException();
            return address.Address;
        }
        catch (FormatException) { throw new ArgumentException("Enter a valid email address without a display name."); }
    }

    private static string ParseRecipients(string value)
    {
        var parts = value.Split([',', ';'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is 0 or > 50) throw new ArgumentException("Enter between 1 and 50 recipient addresses.");
        return string.Join(",", parts.Select(ParseAddress).Distinct(StringComparer.OrdinalIgnoreCase));
    }

    private static string NormalizeList(string value)
    {
        if (value.Length > 16000) throw new ArgumentException("The alert list is too long.");
        var items = value.Split(['\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (items.Any(item => item.Any(char.IsControl))) throw new ArgumentException("The alert list contains invalid characters.");
        return string.Join('\n', items.Distinct(StringComparer.OrdinalIgnoreCase));
    }
}
