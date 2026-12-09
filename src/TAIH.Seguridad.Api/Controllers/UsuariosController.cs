using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auth;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/usuarios")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class UsuariosController(ISender sender) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Crear(CreateUserRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var id = await sender.Send(new CreateUserCommand(request.PersonalUuid, request.NombreUsuario,
                request.Password, request.Roles), cancellationToken);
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
        catch (FluentValidation.ValidationException exception)
        {
            return BadRequest(new ApiErrorResponse(exception.Errors.Select(error => new ApiError(
                "SOLICITUD_INVALIDA", "Bad Request", error.ErrorMessage, 400)).ToArray()));
        }
    }
}
