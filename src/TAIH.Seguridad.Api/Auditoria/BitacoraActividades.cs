using System.Security.Claims;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Persistence;
using TAIH.Seguridad.SecurityLibrary;

namespace TAIH.Seguridad.Api.Auditoria;

/// <summary>
/// Guarda las actividades en <c>seguridad.bitacora_actividad</c> (base primaria).
/// Usa su propio DbContext, así que no se mezcla con los cambios de la petición. Si falla, solo lo deja
/// en el log: la bitácora nunca debe tumbar un login ni una operación.
/// Agrega la IP de la petición a los detalles.
/// </summary>
public sealed class BitacoraActividades(
    IServiceScopeFactory scopes,
    IHttpContextAccessor httpContextAccessor,
    TimeProvider timeProvider,
    ILogger<BitacoraActividades> logger) : IBitacora
{
    public async Task RegistrarAsync(Actividad actividad, CancellationToken cancellationToken = default)
        => await RegistrarConfirmadoAsync(actividad, cancellationToken);

    /// <summary>Registra y devuelve si el almacenamiento confirmó el evento.</summary>
    public async Task<bool> RegistrarConfirmadoAsync(Actividad actividad, CancellationToken cancellationToken = default)
    {
        try
        {
            var detalles = actividad.Detalles is null
                ? new Dictionary<string, object?>()
                : new Dictionary<string, object?>(actividad.Detalles);
            var http = httpContextAccessor.HttpContext;
            if (http is not null)
                detalles.TryAdd("ip", FiltroRed.Normalizar(http.Connection.RemoteIpAddress)?.ToString());

            var registro = new BitacoraActividad(timeProvider.GetUtcNow().UtcDateTime, actividad.TipoActor,
                actividad.ModuloOrigen, actividad.Accion, actividad.Resultado, actividad.UsuarioId,
                actividad.ActorExternoId, actividad.Recurso,
                detalles.Count == 0 ? null : JsonSerializer.Serialize(detalles));

            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<SeguridadDbContext>();
            db.BitacoraActividades.Add(registro);
            // Sin el token de la petición: si el cliente se desconecta, la actividad se registra igual.
            await db.SaveChangesAsync(CancellationToken.None);
            return true;
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "No se pudo registrar en la bitácora la actividad {Accion} ({Resultado}).",
                actividad.Accion, actividad.Resultado);
            return false;
        }
    }

    /// <summary>Motivo legible de un token rechazado, sin datos del token.</summary>
    public static string MotivoTokenInvalido(Exception? error) => error switch
    {
        SecurityTokenExpiredException => "TOKEN_EXPIRADO",
        SecurityTokenSignatureKeyNotFoundException or SecurityTokenInvalidSignatureException => "FIRMA_INVALIDA",
        SecurityTokenInvalidAlgorithmException => "ALGORITMO_NO_PERMITIDO",
        SecurityTokenInvalidIssuerException => "EMISOR_INVALIDO",
        SecurityTokenInvalidAudienceException => "AUDIENCIA_INVALIDA",
        _ => "TOKEN_INVALIDO"
    };

    /// <summary>
    /// Actividad hecha con un token de SEG: identifica a la persona por <c>sub</c>, o a la aplicación por
    /// <c>client_id</c> si es un token de servicio.
    /// </summary>
    public static Actividad DelToken(ClaimsPrincipal usuario, string accion, string resultado, string? recurso,
        IReadOnlyDictionary<string, object?>? detalles = null)
    {
        var clientId = usuario.FindFirst("client_id")?.Value;
        if (clientId is not null)
            return new Actividad(accion, resultado, ActorExternoId: clientId, Recurso: recurso, Detalles: detalles,
                TipoActor: TiposActor.Servicio);
        return new Actividad(accion, resultado,
            Guid.TryParse(usuario.FindFirst("sub")?.Value, out var id) ? id : null, Recurso: recurso, Detalles: detalles);
    }
}
