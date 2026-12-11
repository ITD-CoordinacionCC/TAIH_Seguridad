namespace TAIH.Seguridad.Application.Queries;

public sealed record UsuarioResumen(
    Guid Id,
    Guid PersonalUuid,
    string NombreUsuario,
    bool Activo,
    bool Bloqueado,
    DateTime CreadoUtc,
    IReadOnlyList<string> Roles);

public sealed record RolResumen(Guid Id, string Modulo, string Codigo, string Nombre);

public sealed record Pagina<T>(IReadOnlyList<T> Elementos, int NumeroPagina, int TamanoPagina, int Total);

/// <summary>
/// Repositorio de solo lectura. La implementación se conecta a la réplica de la base
/// y la protege contra escrituras accidentales.
/// </summary>
public interface ISeguridadLecturaRepository
{
    Task<Pagina<UsuarioResumen>> ListarUsuariosAsync(int numeroPagina, int tamanoPagina, string? modulo, CancellationToken cancellationToken);
    Task<UsuarioResumen?> ObtenerUsuarioAsync(Guid id, CancellationToken cancellationToken);
    Task<IReadOnlyList<RolResumen>> ListarRolesAsync(string? modulo, CancellationToken cancellationToken);
    Task<IReadOnlyList<Aplicaciones.AplicacionResumen>> ListarAplicacionesAsync(CancellationToken cancellationToken);
    Task<Pagina<Auditoria.ActividadRegistrada>> ConsultarBitacoraAsync(int numeroPagina, int tamanoPagina,
        Auditoria.FiltroBitacora filtro, CancellationToken cancellationToken);
}
