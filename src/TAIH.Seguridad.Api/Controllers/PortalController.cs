using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Application.Aplicaciones;

namespace TAIH.Seguridad.Api.Controllers;

/// <summary>Portal de SEG: a qué módulos puede entrar la persona que inició sesión.</summary>
[ApiController]
[Route("api/portal")]
[Authorize]
public sealed class PortalController(ISender sender) : ControllerBase
{
    /// <summary>
    /// Consulta (réplica). Aplicaciones con página de inicio en los módulos donde el usuario tiene un rol.
    /// El botón "Abrir" solo lleva a esa página; el módulo inicia sesión con /connect/authorize
    /// y, como la sesión central ya existe, el usuario no vuelve a escribir su contraseña.
    /// </summary>
    [HttpGet("aplicaciones")]
    public async Task<IActionResult> Aplicaciones(CancellationToken cancellationToken)
    {
        var modulos = User.FindAll("modulo").Select(c => c.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var aplicaciones = (await sender.Send(new ListarAplicacionesQuery(), cancellationToken))
            .Where(a => a.UrlInicio is not null && modulos.Contains(a.Modulo))
            .GroupBy(a => a.UrlInicio)
            .Select(g => g.First())
            .Select(a => new { a.ClientId, a.Nombre, a.Modulo, a.UrlInicio });
        return Ok(new { data = aplicaciones });
    }
}
