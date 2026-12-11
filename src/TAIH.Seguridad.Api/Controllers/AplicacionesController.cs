using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Auditoria;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Application.Aplicaciones;

namespace TAIH.Seguridad.Api.Controllers;

/// <summary>Registro de las aplicaciones de los módulos (clientes del SSO y de tokens de servicio). Solo SEG_ADMIN.</summary>
[ApiController]
[Route("api/aplicaciones")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class AplicacionesController(ISender sender, IBitacora bitacora) : ControllerBase
{
    /// <summary>Consulta (réplica). Nunca devuelve secretos.</summary>
    [HttpGet]
    public async Task<IActionResult> Listar(CancellationToken cancellationToken) =>
        Ok(new { data = await sender.Send(new ListarAplicacionesQuery(), cancellationToken) });

    /// <summary>Comando (primaria). El clientSecret se muestra una sola vez.</summary>
    [HttpPost]
    public async Task<IActionResult> Registrar(RegistrarAplicacionCommand request, CancellationToken cancellationToken)
    {
        try
        {
            var registrada = await sender.Send(request, cancellationToken);
            await bitacora.RegistrarAsync(BitacoraActividades.DelToken(User, AccionesSeguridad.AplicacionRegistrada,
                ResultadosActividad.Exito, $"aplicacion/{registrada.ClientId}", new Dictionary<string, object?>
                {
                    ["modulo"] = request.Modulo?.Trim().ToUpperInvariant(),
                    ["tipo"] = request.Tipo
                }), cancellationToken);
            return StatusCode(StatusCodes.Status201Created, new { data = registrada, aviso = AvisoSecreto(registrada) });
        }
        catch (AplicacionDuplicadaException)
        {
            return Conflict(new ApiErrorResponse([new ApiError("APLICACION_DUPLICADA", "Conflict",
                "Ya existe una aplicación con ese client_id.", 409)]));
        }
    }

    /// <summary>Comando (primaria). Genera un secreto nuevo; el anterior deja de funcionar de inmediato.</summary>
    [HttpPost("{clientId}/secreto")]
    public async Task<IActionResult> RotarSecreto(string clientId, CancellationToken cancellationToken)
    {
        try
        {
            var registrada = await sender.Send(new RotarSecretoCommand(clientId), cancellationToken);
            await bitacora.RegistrarAsync(BitacoraActividades.DelToken(User, AccionesSeguridad.SecretoRotado,
                ResultadosActividad.Exito, $"aplicacion/{registrada.ClientId}"), cancellationToken);
            return Ok(new { data = registrada, aviso = AvisoSecreto(registrada) });
        }
        catch (AplicacionNoEncontradaException)
        {
            return NotFound(new ApiErrorResponse([new ApiError("APLICACION_NO_ENCONTRADA", "Not Found",
                "No existe una aplicación con ese client_id.", 404)]));
        }
        catch (InvalidOperationException)
        {
            return BadRequest(new ApiErrorResponse([new ApiError("APLICACION_PUBLICA", "Bad Request",
                "Una aplicación pública no tiene secreto.", 400)]));
        }
    }

    private static string? AvisoSecreto(AplicacionRegistrada registrada) => registrada.ClientSecret is null ? null :
        "Guarde el clientSecret ahora: SEG solo guarda su hash y no lo puede volver a mostrar. Entréguelo por enlace de un solo uso.";
}
