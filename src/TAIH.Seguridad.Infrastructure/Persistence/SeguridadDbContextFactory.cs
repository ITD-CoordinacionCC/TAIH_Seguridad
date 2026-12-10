using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class SeguridadDbContextFactory : IDesignTimeDbContextFactory<SeguridadDbContext>
{
    public SeguridadDbContext CreateDbContext(string[] args)
    {
        var connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Seguridad");
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("Define ConnectionStrings__Seguridad antes de ejecutar herramientas EF Core para impedir el uso accidental de otra base.");
        var options = new DbContextOptionsBuilder<SeguridadDbContext>()
            .UseNpgsql(connectionString)
            .Options;
        return new SeguridadDbContext(options);
    }
}
