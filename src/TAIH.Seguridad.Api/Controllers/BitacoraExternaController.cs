using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Auditoria;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auditoria;

namespace TAIH.Seguridad.Api.Controllers;

/// <summary>Recepción de actividades enviadas por módulos autenticados con token de servicio.</summary>
[ApiController]
[Route("api/bitacora")]
[Authorize(Roles = JwtTokenIssuer.RolServicio)]
public sealed class BitacoraExternaController(BitacoraActividades bitacora) : ControllerBase
{
    /// <summary>Registra una actividad del módulo asociado al token de servicio.</summary>
    [HttpPost("actividades")]
    [RequestSizeLimit(32 * 1024)]
    public async Task<IActionResult> Registrar(RegistroActividadExternaRequest request, CancellationToken cancellationToken)
    {
        var modulo = User.FindFirst("modulo")?.Value;
        var clientId = User.FindFirst("client_id")?.Value;
        if (string.IsNullOrWhiteSpace(modulo) || string.IsNullOrWhiteSpace(clientId))
            return Unauthorized(new ApiErrorResponse([new ApiError("TOKEN_SERVICIO_INVALIDO", "Unauthorized",
                "El token de servicio no contiene el módulo y cliente requeridos.", 401)]));

        var accion = request.Accion?.Trim().ToUpperInvariant();
        var resultado = request.Resultado?.Trim().ToUpperInvariant();
        if (string.IsNullOrWhiteSpace(accion) || accion.Length > 120 || !System.Text.RegularExpressions.Regex.IsMatch(accion, "^[A-Z0-9_]+$"))
            return BadRequest(new ApiErrorResponse([new ApiError("ACCION_INVALIDA", "Bad Request",
                "accion es obligatorio y debe contener solo letras, números o guion bajo (máximo 120 caracteres).", 400)]));
        if (resultado is null || !ResultadosActividad.Todos.Contains(resultado))
            return BadRequest(new ApiErrorResponse([new ApiError("RESULTADO_INVALIDO", "Bad Request",
                "resultado debe ser EXITO, FALLO o DENEGADO.", 400)]));
        if (request.UsuarioId is not null && request.ActorExternoId is not null)
            return BadRequest(new ApiErrorResponse([new ApiError("ACTOR_AMBIGUO", "Bad Request",
                "Envíe usuarioId o actorExternoId, pero no ambos.", 400)]));
        if (request.ActorExternoId is { Length: > 200 } || request.Recurso is { Length: > 300 })
            return BadRequest(new ApiErrorResponse([new ApiError("CAMPO_DEMASIADO_LARGO", "Bad Request",
                "actorExternoId admite hasta 200 caracteres y recurso hasta 300.", 400)]));
        if (request.Detalles is { ValueKind: not JsonValueKind.Object })
            return BadRequest(new ApiErrorResponse([new ApiError("DETALLES_INVALIDOS", "Bad Request",
                "detalles debe ser un objeto JSON.", 400)]));
        if (request.Detalles is { } detallesJson && System.Text.Encoding.UTF8.GetByteCount(detallesJson.GetRawText()) > 16 * 1024)
            return BadRequest(new ApiErrorResponse([new ApiError("DETALLES_DEMASIADO_GRANDES", "Bad Request",
                "detalles admite hasta 16 KB.", 400)]));

        var detalles = request.Detalles is { } json
            ? json.EnumerateObject().ToDictionary(prop => prop.Name, prop => (object?)prop.Value.Clone())
            : null;
        // La IP la agrega SEG desde la conexión; no se acepta una IP declarada por el módulo.
        detalles?.Remove("ip");
        var actividad = new Actividad(accion, resultado, request.UsuarioId,
            request.ActorExternoId ?? (request.UsuarioId is null ? clientId : null),
            request.Recurso?.Trim(), detalles,
            request.UsuarioId is not null || request.ActorExternoId is not null ? TiposActor.Usuario : TiposActor.Servicio,
            modulo.Trim().ToUpperInvariant());

        if (!await bitacora.RegistrarConfirmadoAsync(actividad, cancellationToken))
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ApiErrorResponse([new ApiError(
                "BITACORA_NO_DISPONIBLE", "Service Unavailable", "No fue posible guardar la actividad.", 503)]));

        return Ok(new { data = new { registrado = true } });
    }
}

public sealed class RegistroActividadExternaRequest
{
    public string? Accion { get; init; }
    public string? Resultado { get; init; }
    public Guid? UsuarioId { get; init; }
    public string? ActorExternoId { get; init; }
    public string? Recurso { get; init; }
    public JsonElement? Detalles { get; init; }
}
