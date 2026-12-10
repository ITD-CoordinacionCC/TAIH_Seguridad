using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Application.Queries;
using TAIH.Seguridad.SecurityLibrary;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(ISender sender) : ControllerBase
{
    /// <summary>Comando: valida credenciales y actualiza el bloqueo de la cuenta en la primaria.</summary>
    [HttpPost("login")]
    [EnableRateLimiting(TaihProteccion.PoliticaLogin)]
    [ProducesResponseType<TokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status429TooManyRequests)]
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
    }

    /// <summary>Consulta: datos del usuario del token, leídos de la réplica.</summary>
    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Me(CancellationToken cancellationToken)
    {
        if (!Guid.TryParse(User.FindFirst("sub")?.Value, out var usuarioId))
            return Unauthorized(new ApiErrorResponse([new ApiError(
                "TOKEN_INVALIDO", "Unauthorized", "Se requiere un token válido.", 401)]));

        var usuario = await sender.Send(new ObtenerUsuarioQuery(usuarioId), cancellationToken);
        return usuario is null
            ? NotFound(new ApiErrorResponse([new ApiError("USUARIO_NO_ENCONTRADO", "Not Found",
                "El usuario del token no existe.", 404)]))
            : Ok(new { data = usuario });
    }
}
