using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Application.Queries;

namespace TAIH.Seguridad.Infrastructure.Persistence.Lectura;

public sealed class SeguridadLecturaRepository(SeguridadLecturaContextFactory factory, TimeProvider timeProvider)
    : ISeguridadLecturaRepository, IAsyncDisposable, IDisposable
{
    private SeguridadDbContext? _db;
    private SeguridadDbContext Db => _db ??= factory.Crear();

    public async Task<Pagina<UsuarioResumen>> ListarUsuariosAsync(int numeroPagina, int tamanoPagina, string? modulo,
        CancellationToken cancellationToken)
    {
        var ahora = timeProvider.GetUtcNow().UtcDateTime;
        var query = Db.Usuarios.AsQueryable();
        if (modulo is not null)
            query = query.Where(u => u.Roles.Any(r => r.Activo && r.Rol.Modulo == modulo));

        var total = await query.CountAsync(cancellationToken);
        var elementos = await query
            .OrderBy(u => u.NombreUsuario)
            .Skip((numeroPagina - 1) * tamanoPagina)
            .Take(tamanoPagina)
            .Select(u => new UsuarioResumen(
                u.Id, u.PersonalUuid, u.NombreUsuario, u.Activo,
                u.BloqueadoHastaUtc != null && u.BloqueadoHastaUtc > ahora,
                u.CreadoUtc,
                u.Roles.Where(r => r.Activo).OrderBy(r => r.Rol.Modulo).ThenBy(r => r.Rol.Codigo)
                    .Select(r => r.Rol.Modulo + "_" + r.Rol.Codigo).ToList()))
            .ToListAsync(cancellationToken);

        return new Pagina<UsuarioResumen>(elementos, numeroPagina, tamanoPagina, total);
    }

    public Task<UsuarioResumen?> ObtenerUsuarioAsync(Guid id, CancellationToken cancellationToken)
    {
        var ahora = timeProvider.GetUtcNow().UtcDateTime;
        return Db.Usuarios
            .Where(u => u.Id == id)
            .Select(u => new UsuarioResumen(
                u.Id, u.PersonalUuid, u.NombreUsuario, u.Activo,
                u.BloqueadoHastaUtc != null && u.BloqueadoHastaUtc > ahora,
                u.CreadoUtc,
                u.Roles.Where(r => r.Activo).OrderBy(r => r.Rol.Modulo).ThenBy(r => r.Rol.Codigo)
                    .Select(r => r.Rol.Modulo + "_" + r.Rol.Codigo).ToList()))
            .SingleOrDefaultAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<RolResumen>> ListarRolesAsync(string? modulo, CancellationToken cancellationToken)
    {
        var query = Db.Roles.AsQueryable();
        if (modulo is not null) query = query.Where(r => r.Modulo == modulo);
        return await query.OrderBy(r => r.Modulo).ThenBy(r => r.Codigo)
            .Select(r => new RolResumen(r.Id, r.Modulo, r.Codigo, r.Nombre))
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<Application.Aplicaciones.AplicacionResumen>> ListarAplicacionesAsync(CancellationToken cancellationToken) =>
        (await Db.Aplicaciones.Where(a => a.Activo).OrderBy(a => a.Modulo).ThenBy(a => a.ClientId).ToListAsync(cancellationToken))
            .Select(Application.Aplicaciones.AplicacionResumen.De).ToList();

    public async Task<Pagina<ActividadRegistrada>> ConsultarBitacoraAsync(int numeroPagina, int tamanoPagina,
        FiltroBitacora filtro, CancellationToken cancellationToken)
    {
        var query = Db.BitacoraActividades.AsQueryable();
        if (filtro.UsuarioId is { } usuarioId) query = query.Where(a => a.UsuarioId == usuarioId);
        if (filtro.Actor is { } actor)
            query = query.Where(a => a.ActorExternoId == actor || (a.Usuario != null && a.Usuario.NombreUsuario == actor));
        if (filtro.Modulo is { } modulo) query = query.Where(a => a.ModuloOrigen == modulo);
        if (filtro.Accion is { } accion) query = query.Where(a => a.Accion == accion);
        if (filtro.Resultado is { } resultado) query = query.Where(a => a.Resultado == resultado);
        if (filtro.DesdeUtc is { } desde) query = query.Where(a => a.FechaUtc >= desde);
        if (filtro.HastaUtc is { } hasta) query = query.Where(a => a.FechaUtc < hasta);

        var total = await query.CountAsync(cancellationToken);
        var elementos = await query
            .OrderByDescending(a => a.FechaUtc).ThenBy(a => a.Id)
            .Skip((numeroPagina - 1) * tamanoPagina)
            .Take(tamanoPagina)
            .Select(a => new ActividadRegistrada(a.Id, a.FechaUtc, a.TipoActor, a.UsuarioId,
                a.Usuario != null ? a.Usuario.NombreUsuario : null, a.ActorExternoId, a.ModuloOrigen, a.Accion,
                a.Recurso, a.Resultado, a.DetallesJson))
            .ToListAsync(cancellationToken);
        return new Pagina<ActividadRegistrada>(elementos, numeroPagina, tamanoPagina, total);
    }

    public ValueTask DisposeAsync() => _db?.DisposeAsync() ?? ValueTask.CompletedTask;

    public void Dispose() => _db?.Dispose();
}
