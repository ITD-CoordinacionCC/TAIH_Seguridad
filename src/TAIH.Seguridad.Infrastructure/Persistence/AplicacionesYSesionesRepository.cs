using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Aplicaciones;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class AplicacionClienteRepository(SeguridadDbContext dbContext) : IAplicacionClienteRepository
{
    public Task<AplicacionCliente?> BuscarAsync(string clientId, CancellationToken cancellationToken) =>
        dbContext.Aplicaciones.SingleOrDefaultAsync(x => x.ClientId == clientId, cancellationToken);

    public async Task<IReadOnlyList<AplicacionCliente>> ListarActivasAsync(CancellationToken cancellationToken) =>
        await dbContext.Aplicaciones.AsNoTracking().Where(x => x.Activo).ToListAsync(cancellationToken);

    public Task<bool> ExisteAsync(string clientId, CancellationToken cancellationToken) =>
        dbContext.Aplicaciones.AnyAsync(x => x.ClientId == clientId, cancellationToken);

    public async Task AgregarAsync(AplicacionCliente aplicacion, CancellationToken cancellationToken)
    {
        dbContext.Aplicaciones.Add(aplicacion);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public Task GuardarCambiosAsync(CancellationToken cancellationToken) => dbContext.SaveChangesAsync(cancellationToken);
}

public sealed class SesionRepository(SeguridadDbContext dbContext) : ISesionRepository
{
    public async Task CrearAsync(SesionUsuario sesion, CancellationToken cancellationToken)
    {
        dbContext.Sesiones.Add(sesion);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public Task<SesionUsuario?> ObtenerAsync(Guid id, CancellationToken cancellationToken) =>
        dbContext.Sesiones
            .Include(x => x.Usuario).ThenInclude(u => u.Roles.Where(r => r.Activo)).ThenInclude(r => r.Rol)
            .SingleOrDefaultAsync(x => x.Id == id, cancellationToken);

    public Task GuardarCambiosAsync(CancellationToken cancellationToken) => dbContext.SaveChangesAsync(cancellationToken);
}
