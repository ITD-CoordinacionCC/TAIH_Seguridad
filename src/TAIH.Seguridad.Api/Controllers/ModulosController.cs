using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/modulos")]
[Authorize(Policy = "ModuleAccess")]
public sealed class ModulosController : ControllerBase
{
    [HttpGet("{modulo}")]
    public IActionResult ObtenerModulo(string modulo)
    {
        var prefix = $"{modulo}_";
        var roles = User.FindAll("rol").Select(x => x.Value)
            .Where(role => role.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        return Ok(new { data = new { modulo = modulo.ToUpperInvariant(), roles } });
    }
}
