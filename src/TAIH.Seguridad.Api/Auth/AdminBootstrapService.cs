using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Persistence;

namespace TAIH.Seguridad.Api.Auth;

public sealed class AdminBootstrapService(IServiceScopeFactory scopeFactory, IConfiguration configuration) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var username = configuration["BootstrapAdmin:NombreUsuario"];
        var password = configuration["BootstrapAdmin:Password"];
        var personalUuidValue = configuration["BootstrapAdmin:PersonalUuid"];
        var bootstrapRequested = !string.IsNullOrWhiteSpace(username) ||
            !string.IsNullOrWhiteSpace(password) || !string.IsNullOrWhiteSpace(personalUuidValue);
        if (!bootstrapRequested)
        {
            await using var checkScope = scopeFactory.CreateAsyncScope();
            var checkDb = checkScope.ServiceProvider.GetRequiredService<SeguridadDbContext>();
            if (await checkDb.Usuarios.AnyAsync(cancellationToken)) return;
            throw new InvalidOperationException(
                "La base de Seguridad no contiene usuarios. Configure BootstrapAdmin__NombreUsuario, BootstrapAdmin__PersonalUuid y BootstrapAdmin__Password para crear el primer administrador.");
        }
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password) ||
            !Guid.TryParse(personalUuidValue, out var personalUuid) || password.Length < 12)
            throw new InvalidOperationException("BootstrapAdmin requiere NombreUsuario, PersonalUuid UUID y Password de al menos 12 caracteres.");

        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SeguridadDbContext>();
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await db.Database.ExecuteSqlRawAsync("SELECT pg_advisory_xact_lock(8439921801)", cancellationToken);
        if (await db.Usuarios.AnyAsync(cancellationToken))
        {
            await transaction.CommitAsync(cancellationToken);
            return;
        }

        var adminRole = await db.Roles.SingleOrDefaultAsync(x => x.Modulo == "SEG" && x.Codigo == "ADMIN", cancellationToken);
        if (adminRole is null)
        {
            adminRole = new Rol("SEG", "ADMIN", "Administrador de Seguridad");
            db.Roles.Add(adminRole);
            await db.SaveChangesAsync(cancellationToken);
        }

        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        var admin = new Usuario(personalUuid, username, hasher.Hash(password));
        admin.Roles.Add(new UsuarioRol(admin.Id, adminRole.Id));
        db.Usuarios.Add(admin);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
