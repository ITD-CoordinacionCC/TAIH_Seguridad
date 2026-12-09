using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auth;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/roles")]
[Authorize(Roles = "SEG_ADMIN")]
public sealed class RolesController(ISender sender) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Crear(CreateRoleRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var id = await sender.Send(new CreateRoleCommand(request.Modulo, request.Codigo, request.Nombre), cancellationToken);
            return StatusCode(StatusCodes.Status201Created, new { data = new { id } });
        }
        catch (DuplicateRoleException)
        {
            return Conflict(new ApiErrorResponse([new ApiError("ROL_DUPLICADO", "Conflict",
                "Ya existe ese rol para el módulo indicado.", 409)]));
        }
        catch (FluentValidation.ValidationException exception)
        {
            return BadRequest(new ApiErrorResponse(exception.Errors.Select(error => new ApiError(
                "SOLICITUD_INVALIDA", "Bad Request", error.ErrorMessage, 400)).ToArray()));
        }
    }
}
