using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class SeguridadDbContextFactory : IDesignTimeDbContextFactory<SeguridadDbContext>
{
    public SeguridadDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Seguridad")
            ?? "Host=localhost;Database=hospital_seguridad;Username=postgres";
        var options = new DbContextOptionsBuilder<SeguridadDbContext>()
            .UseNpgsql(connectionString)
            .Options;
        return new SeguridadDbContext(options);
    }
}
