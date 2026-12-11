using System.Text.Json;
using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Application.Auditoria;

namespace TAIH.Seguridad.Api.Controllers;

/// <summary>Bitácora de actividades de Seguridad (CU26, CU31). Solo lectura y solo SEG_ADMIN.</summary>
[ApiController]
[Route("api/bitacora")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class BitacoraController(ISender sender) : ControllerBase
{
    /// <summary>
    /// Consulta (réplica), de la más reciente a la más antigua. Todos los filtros son opcionales.
    /// <c>actor</c> busca por nombre de usuario, usuario intentado en un login o client_id.
    /// <c>desde</c> incluye y <c>hasta</c> excluye (ISO 8601, por ejemplo 2026-12-10T00:00:00Z).
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> Consultar(
        [FromQuery] int pagina = 1, [FromQuery] int tamanoPagina = 50,
        [FromQuery] Guid? usuarioId = null, [FromQuery] string? actor = null, [FromQuery] string? modulo = null,
        [FromQuery] string? accion = null, [FromQuery] string? resultado = null,
        [FromQuery] DateTime? desde = null, [FromQuery] DateTime? hasta = null,
        CancellationToken cancellationToken = default)
    {
        var resultadoPagina = await sender.Send(new ConsultarBitacoraQuery(pagina, tamanoPagina, usuarioId, actor, modulo,
            accion, resultado, desde, hasta), cancellationToken);
        return Ok(new
        {
            data = resultadoPagina.Elementos.Select(a => new
            {
                a.Id,
                a.FechaUtc,
                a.TipoActor,
                a.UsuarioId,
                a.NombreUsuario,
                a.ActorExternoId,
                a.ModuloOrigen,
                a.Accion,
                a.Recurso,
                a.Resultado,
                Detalles = a.DetallesJson is null ? (JsonElement?)null : JsonSerializer.Deserialize<JsonElement>(a.DetallesJson)
            }),
            meta = new { pagina = resultadoPagina.NumeroPagina, tamanoPagina = resultadoPagina.TamanoPagina, total = resultadoPagina.Total }
        });
    }
}
