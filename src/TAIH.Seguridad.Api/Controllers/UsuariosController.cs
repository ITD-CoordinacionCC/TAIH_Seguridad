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
[Route("api/usuarios")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class UsuariosController(ISender sender, IBitacora bitacora) : ControllerBase
{
    /// <summary>Consulta (réplica).</summary>
    [HttpGet]
    public async Task<IActionResult> Listar([FromQuery] int pagina = 1, [FromQuery] int tamanoPagina = 20,
        [FromQuery] string? modulo = null, CancellationToken cancellationToken = default)
    {
        var resultado = await sender.Send(new ListarUsuariosQuery(pagina, tamanoPagina, modulo), cancellationToken);
        return Ok(new
        {
            data = resultado.Elementos,
            meta = new { pagina = resultado.NumeroPagina, tamanoPagina = resultado.TamanoPagina, total = resultado.Total }
        });
    }

    /// <summary>Consulta (réplica).</summary>
    [HttpGet("{id:guid}")]
    public async Task<IActionResult> Obtener(Guid id, CancellationToken cancellationToken)
    {
        var usuario = await sender.Send(new ObtenerUsuarioQuery(id), cancellationToken);
        return usuario is null
            ? NotFound(new ApiErrorResponse([new ApiError("USUARIO_NO_ENCONTRADO", "Not Found",
                "No existe un usuario con ese id.", 404)]))
            : Ok(new { data = usuario });
    }

    /// <summary>Comando (primaria).</summary>
    [HttpPost]
    public async Task<IActionResult> Crear(CreateUserRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var id = await sender.Send(new CreateUserCommand(request.PersonalUuid, request.NombreUsuario,
                request.Password, request.Roles), cancellationToken);
            await bitacora.RegistrarAsync(BitacoraActividades.DelToken(User, AccionesSeguridad.UsuarioCreado,
                ResultadosActividad.Exito, $"usuario/{id}", new Dictionary<string, object?>
                {
                    ["nombreUsuario"] = request.NombreUsuario,
                    ["roles"] = request.Roles.Select(r => $"{r.Modulo}_{r.Codigo}".ToUpperInvariant()).ToArray()
                }), cancellationToken);
            return StatusCode(StatusCodes.Status201Created, new { data = new { id } });
        }
        catch (UnknownRoleException)
        {
            return BadRequest(new ApiErrorResponse([new ApiError("ROL_DESCONOCIDO", "Bad Request",
                "Uno o más roles no existen.", 400)]));
        }
        catch (DuplicateUserException)
        {
            return Conflict(new ApiErrorResponse([new ApiError("USUARIO_DUPLICADO", "Conflict",
                "El nombre de usuario o personalUuid ya está registrado.", 409)]));
        }
    }
}
