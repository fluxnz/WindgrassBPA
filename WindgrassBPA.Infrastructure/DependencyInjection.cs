using WindgrassBPA.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace WindgrassBPA.Infrastructure;

public static class DependencyInjection
{
    public static IServiceCollection AddInfrastructure(
        this IServiceCollection services,
        string? connectionString)
    {
        var connectionStringConfigured = !string.IsNullOrWhiteSpace(connectionString);
        services.AddSingleton(new DatabaseConfigurationStatus(connectionStringConfigured));
        if (!connectionStringConfigured)
        {
            return services;
        }

        services.AddDbContextFactory<WindgrassBPADbContext>(options => options.UseSqlServer(connectionString));
        return services;
    }
}
