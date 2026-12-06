using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace WindgrassBPA.Web;

public sealed class ExternalSystemService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> DatabaseFactory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<List<ExternalSystem>> GetAsync(CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        return await database.ExternalSystems.AsNoTracking().OrderBy(item => item.Name).ToListAsync(cancellationToken);
    }

    public async Task AddAsync(string name, string address, string? description, CancellationToken cancellationToken = default)
    {
        name = name.Trim();
        address = address.Trim();
        description = description?.Trim();
        if (name.Length is 0 or > 200 || description?.Length > 1000)
        {
            throw new ArgumentException("Enter a name of up to 200 characters and a description of up to 1,000 characters.");
        }

        var uri = ValidateAddress(address);
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        database.ExternalSystems.Add(new ExternalSystem { Name = name, Address = uri.AbsoluteUri, Description = description });
        await database.SaveChangesAsync(cancellationToken);
    }

    internal static Uri ValidateAddress(string address)
    {
        if (address.Length > 2048 || !Uri.TryCreate(address, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            throw new ArgumentException("Enter a valid HTTP(S) address without credentials, query parameters, or a fragment.");
        }

        return uri;
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await using var database = await DatabaseFactory.CreateDbContextAsync(cancellationToken);
        var item = await database.ExternalSystems.FindAsync([id], cancellationToken)
            ?? throw new InvalidOperationException("The external system no longer exists.");
        database.ExternalSystems.Remove(item);
        await database.SaveChangesAsync(cancellationToken);
    }
}
