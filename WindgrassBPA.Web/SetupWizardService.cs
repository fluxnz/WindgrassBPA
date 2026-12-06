using Microsoft.EntityFrameworkCore;
using WindgrassBPA.Core.Entities;
using WindgrassBPA.Infrastructure;
using WindgrassBPA.Infrastructure.Data;

namespace WindgrassBPA.Web;

public sealed class SetupWizardService(IServiceProvider services, DatabaseConfigurationStatus status)
{
    private IDbContextFactory<WindgrassBPADbContext> Factory => status.ConnectionStringConfigured
        ? services.GetRequiredService<IDbContextFactory<WindgrassBPADbContext>>()
        : throw new InvalidOperationException("SQL Server is not configured.");

    public async Task<bool> IsCompleteAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        return await db.ScanSettings.AsNoTracking().Where(s => s.Id == 1)
            .Select(s => s.SetupCompleted).SingleOrDefaultAsync(token);
    }

    public async Task CompleteAsync(CancellationToken token = default)
    {
        await using var db = await Factory.CreateDbContextAsync(token);
        var settings = await db.ScanSettings.SingleOrDefaultAsync(s => s.Id == 1, token);
        if (settings is null)
        {
            settings = new ScanSettings();
            db.ScanSettings.Add(settings);
        }
        settings.SetupCompleted = true;
        await db.SaveChangesAsync(token);
    }
}
