using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Application.Auth;

/// <summary>Sesiones centrales del SSO (base primaria: se crean, se revisan y se revocan).</summary>
public interface ISesionRepository
{
    Task CrearAsync(SesionUsuario sesion, CancellationToken cancellationToken);

    /// <summary>La sesión con su usuario y los roles activos del usuario.</summary>
    Task<SesionUsuario?> ObtenerAsync(Guid id, CancellationToken cancellationToken);

    Task GuardarCambiosAsync(CancellationToken cancellationToken);
}
