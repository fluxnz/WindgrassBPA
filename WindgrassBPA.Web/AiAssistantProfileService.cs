using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed record AiProfileInfo(Guid Id, string Name, string Location, string Provider,
    string BaseAddress, string Model, bool HasApiKey, Guid Revision);

public sealed partial class AiAssistantProfileService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> DatabaseFactory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex ModelPattern();

    public async Task<List<AiProfileInfo>> GetAsync(CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        return await database.AiAssistantProfiles.AsNoTracking().OrderBy(p => p.Name)
            .Select(p => new AiProfileInfo(p.Id, p.Name, p.Location, p.Provider, p.BaseAddress,
                p.Model, p.ProtectedApiKey != null, p.Revision)).ToListAsync(cancellationToken);
    }

    public async Task<Guid> SaveAsync(Guid? id, string name, string location, string provider, string address,
        string model, string? apiKey, bool clearApiKey, CancellationToken cancellationToken = default)
    {
        name = name.Trim();
        model = model.Trim();
        apiKey = apiKey?.Trim();
        if (name.Length is 0 or > 200 || !ModelPattern().IsMatch(model))
            throw new ArgumentException("Enter a name and a valid model identifier of up to 128 characters.");
        if (location is not ("Local" or "Remote") || provider is not ("Ollama" or "OpenAI" or "Anthropic"))
            throw new ArgumentException("Select a supported location and provider.");
        if (provider == "Anthropic" && location != "Remote")
            throw new ArgumentException("Anthropic profiles must be remote.");
        if (apiKey?.Length > 4096 || (apiKey is not null && apiKey.Any(char.IsControl)))
            throw new ArgumentException("The API key is invalid.");
        if (clearApiKey && !string.IsNullOrEmpty(apiKey))
            throw new ArgumentException("Enter a replacement API key or clear the existing key, not both.");

        var uri = ValidateAddress(location, address);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var profile = id.HasValue
            ? await database.AiAssistantProfiles.SingleOrDefaultAsync(p => p.Id == id, cancellationToken)
                ?? throw new InvalidOperationException("The AI profile no longer exists.")
            : new AiAssistantProfile { Name = name, Location = location, Provider = provider,
                BaseAddress = uri.AbsoluteUri, Model = model };

        if (profile.ProtectedApiKey is not null &&
            (profile.BaseAddress != uri.AbsoluteUri || profile.Provider != provider || profile.Location != location) &&
            string.IsNullOrEmpty(apiKey) && !clearApiKey)
            throw new ArgumentException("Changing the destination or provider requires replacing or clearing the saved API key.");

        var active = id.HasValue && await database.AiInsightConfigurations.AnyAsync(
            settings => settings.Id == 1 && settings.ProfileId == id, cancellationToken);
        if (active && (location != "Local" || !string.IsNullOrEmpty(apiKey) ||
            (profile.ProtectedApiKey is not null && !clearApiKey)))
            throw new ArgumentException("Disable automatic insights before making this profile remote or adding an API key.");

        if (clearApiKey) profile.ProtectedApiKey = null;
        if (!string.IsNullOrEmpty(apiKey)) profile.ProtectedApiKey = Protect(apiKey);
        profile.Name = name;
        profile.Location = location;
        profile.Provider = provider;
        profile.BaseAddress = uri.AbsoluteUri;
        profile.Model = model;
        profile.Revision = Guid.NewGuid();
        if (!id.HasValue) database.AiAssistantProfiles.Add(profile);
        await database.SaveChangesAsync(cancellationToken);
        return profile.Id;
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var profile = await database.AiAssistantProfiles.FindAsync([id], cancellationToken)
            ?? throw new InvalidOperationException("The AI profile no longer exists.");
        var settings = await database.AiInsightConfigurations.FindAsync([1], cancellationToken);
        if (settings?.ProfileId == id)
        {
            settings.ProfileId = null;
            settings.Revision = Guid.NewGuid();
        }
        database.AiAssistantProfiles.Remove(profile);
        await database.SaveChangesAsync(cancellationToken);
    }

    public async Task<Guid?> GetInsightProfileIdAsync(CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        return await database.AiInsightConfigurations.AsNoTracking().Where(item => item.Id == 1)
            .Select(item => item.ProfileId).SingleOrDefaultAsync(cancellationToken);
    }

    public async Task SetInsightProfileAsync(Guid? id, CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        if (id.HasValue)
        {
            var profile = await database.AiAssistantProfiles.AsNoTracking()
                .SingleOrDefaultAsync(p => p.Id == id, cancellationToken)
                ?? throw new InvalidOperationException("The AI profile no longer exists.");
            if (profile.Location != "Local" || profile.ProtectedApiKey is not null)
                throw new ArgumentException("Automatic discovery insights require a local profile without an API key.");
            ValidateAddress(profile.Location, profile.BaseAddress);
        }
        var settings = await database.AiInsightConfigurations.FindAsync([1], cancellationToken);
        if (settings is null)
        {
            settings = new AiInsightConfiguration { Id = 1 };
            database.AiInsightConfigurations.Add(settings);
        }
        settings.ProfileId = id;
        settings.Revision = Guid.NewGuid();
        await database.SaveChangesAsync(cancellationToken);
    }

    internal async Task<(AiProfileInfo Profile, string? ApiKey)> GetForRequestAsync(
        AiProfileInfo selected, CancellationToken cancellationToken)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var profile = await database.AiAssistantProfiles.AsNoTracking()
            .SingleOrDefaultAsync(p => p.Id == selected.Id, cancellationToken)
            ?? throw new InvalidOperationException("The selected AI profile no longer exists.");
        if (profile.Revision != selected.Revision)
            throw new InvalidOperationException("The selected AI profile changed. Reload the page and review its destination.");
        ValidateAddress(profile.Location, profile.BaseAddress);
        var info = new AiProfileInfo(profile.Id, profile.Name, profile.Location, profile.Provider,
            profile.BaseAddress, profile.Model, profile.ProtectedApiKey is not null, profile.Revision);
        return (info, profile.ProtectedApiKey is null ? null : Unprotect(profile.ProtectedApiKey));
    }

    internal static Uri ValidateAddress(string location, string address)
    {
        address = address.Trim();
        if (address.Length > 2048 || !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            (location == "Local" && !IsLocalAddressAllowed(uri)) ||
            (location == "Remote" && uri.Scheme != "https") ||
            location is not ("Local" or "Remote"))
            throw new ArgumentException("Local IP addresses must be private or loopback and use HTTP(S); hostnames require HTTPS except localhost. Remote addresses require HTTPS. Credentials, query strings and fragments are not allowed.");
        return new Uri(uri.AbsoluteUri.TrimEnd('/') + "/");
    }

    private static bool IsLocalAddressAllowed(Uri uri)
    {
        if (uri.Scheme is not ("http" or "https")) return false;
        if (!IPAddress.TryParse(uri.DnsSafeHost, out var address))
            return uri.Scheme == "https" || uri.IsLoopback;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        var bytes = address.GetAddressBytes();
        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => bytes[0] == 10 ||
                (bytes[0] == 172 && bytes[1] is >= 16 and <= 31) ||
                (bytes[0] == 192 && bytes[1] == 168),
            AddressFamily.InterNetworkV6 => (bytes[0] & 0xfe) == 0xfc,
            _ => false
        };
    }

    private static string Protect(string value)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("API key protection requires Windows.");
        return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.LocalMachine));
    }

    private static string Unprotect(string value)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("API key protection requires Windows.");
        return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(value), null, DataProtectionScope.LocalMachine));
    }
}
