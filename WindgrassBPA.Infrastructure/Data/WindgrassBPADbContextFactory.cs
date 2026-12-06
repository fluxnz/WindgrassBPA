using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace WindgrassBPA.Infrastructure.Data;

public sealed class WindgrassBPADbContextFactory : IDesignTimeDbContextFactory<WindgrassBPADbContext>
{
    public WindgrassBPADbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<WindgrassBPADbContext>()
            .UseSqlServer("Server=(localdb)\\MSSQLLocalDB;Database=WindgrassBPA;Integrated Security=True;TrustServerCertificate=True")
            .Options;

        return new WindgrassBPADbContext(options);
    }
}
