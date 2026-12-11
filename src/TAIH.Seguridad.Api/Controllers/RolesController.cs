using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Auditoria;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Application.Queries;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/roles")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class RolesController(ISender sender, IBitacora bitacora) : ControllerBase
{
    /// <summary>Consulta (réplica).</summary>
    [HttpGet]
    public async Task<IActionResult> Listar([FromQuery] string? modulo, CancellationToken cancellationToken) =>
        Ok(new { data = await sender.Send(new ListarRolesQuery(modulo), cancellationToken) });

    /// <summary>Comando (primaria).</summary>
    [HttpPost]
    public async Task<IActionResult> Crear(CreateRoleRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var id = await sender.Send(new CreateRoleCommand(request.Modulo, request.Codigo, request.Nombre), cancellationToken);
            await bitacora.RegistrarAsync(BitacoraActividades.DelToken(User, AccionesSeguridad.RolCreado,
                ResultadosActividad.Exito, $"rol/{id}", new Dictionary<string, object?>
                {
                    ["rol"] = $"{request.Modulo}_{request.Codigo}".ToUpperInvariant()
                }), cancellationToken);
            return StatusCode(StatusCodes.Status201Created, new { data = new { id } });
        }
        catch (DuplicateRoleException)
        {
            return Conflict(new ApiErrorResponse([new ApiError("ROL_DUPLICADO", "Conflict",
                "Ya existe ese rol para el módulo indicado.", 409)]));
        }
    }
}
