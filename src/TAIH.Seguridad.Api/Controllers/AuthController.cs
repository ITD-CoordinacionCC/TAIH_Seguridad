using MediatR;
using Microsoft.AspNetCore.Mvc;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auth;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(ISender sender) : ControllerBase
{
    [HttpPost("login")]
    [ProducesResponseType<TokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Login(LoginRequest request, CancellationToken cancellationToken)
    {
        try
        {
            var result = await sender.Send(new LoginCommand(request.NombreUsuario, request.Password), cancellationToken);
            return Ok(new TokenResponse(new TokenData("token", new TokenAttributes(
                result.AccessToken, "Bearer", result.ExpiresIn, result.Modulos))));
        }
        catch (InvalidCredentialsException)
        {
            return Unauthorized(new ApiErrorResponse([new ApiError(
                "CREDENCIALES_INVALIDAS", "Unauthorized", "Las credenciales proporcionadas no son válidas.", 401)]));
        }
        catch (FluentValidation.ValidationException exception)
        {
            return BadRequest(new ApiErrorResponse(exception.Errors.Select(error => new ApiError(
                "SOLICITUD_INVALIDA", "Bad Request", error.ErrorMessage, 400)).ToArray()));
        }
    }
}
