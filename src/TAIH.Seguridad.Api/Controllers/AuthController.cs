using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using TAIH.Seguridad.Api.Auth.Sso;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Application.Queries;
using TAIH.Seguridad.SecurityLibrary;

namespace TAIH.Seguridad.Api.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(ISender sender, IBitacora bitacora) : ControllerBase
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
            HttpContext.Items[UsuarioAutenticadoKey] = result.UsuarioId;
            await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.Login, ResultadosActividad.Exito,
                result.UsuarioId, request.NombreUsuario?.Trim(), Request.Path), cancellationToken);
            return Ok(new TokenResponse(new TokenData("token", new TokenAttributes(
                result.AccessToken, "Bearer", result.ExpiresIn, result.Modulos))));
        }
        catch (InvalidCredentialsException rechazo)
        {
            // El cliente recibe siempre la misma respuesta; el motivo real solo queda en la bitácora.
            var detalles = new Dictionary<string, object?> { ["motivo"] = MotivoBitacora(rechazo.Motivo) };
            if (rechazo.BloqueoActivado) detalles["cuentaBloqueada"] = true;
            await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.Login, ResultadosActividad.Fallo,
                rechazo.UsuarioId, request.NombreUsuario?.Trim(), Request.Path, detalles,
                rechazo.UsuarioId is null ? TiposActor.Anonimo : TiposActor.Usuario), cancellationToken);
            return Unauthorized(new ApiErrorResponse([new ApiError(
                "CREDENCIALES_INVALIDAS", "Unauthorized", "Las credenciales proporcionadas no son válidas.", 401)]));
        }
    }

    private static string MotivoBitacora(MotivoRechazoLogin motivo) => motivo switch
    {
        MotivoRechazoLogin.UsuarioInexistente => "USUARIO_INEXISTENTE",
        MotivoRechazoLogin.CuentaInactiva => "CUENTA_INACTIVA",
        MotivoRechazoLogin.CuentaBloqueada => "CUENTA_BLOQUEADA",
        _ => "CONTRASENA_INCORRECTA"
    };

    /// <summary>
    /// Igual que <c>login</c>, pero además abre la sesión central de SEG (cookie HttpOnly) para el inicio
    /// de sesión único. Lo usa la pantalla de login de SEG; los módulos usan /connect/authorize.
    /// </summary>
    [HttpPost("sesion")]
    [EnableRateLimiting(TaihProteccion.PoliticaLogin)]
    [ProducesResponseType<TokenResponse>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiErrorResponse>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> IniciarSesion(LoginRequest request, [FromServices] ISesionRepository sesiones,
        [FromServices] TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        var respuesta = await Login(request, cancellationToken);
        if (respuesta is OkObjectResult { Value: TokenResponse token } &&
            HttpContext.Items[UsuarioAutenticadoKey] is Guid usuarioId)
        {
            await SesionCentral.IniciarAsync(HttpContext, sesiones, usuarioId, timeProvider.GetUtcNow().UtcDateTime, cancellationToken);
            return Ok(token);
        }
        return respuesta;
    }

    /// <summary>Cierra la sesión central de SEG en este navegador (revoca la sesión en la base).</summary>
    [HttpPost("cerrar-sesion")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    public async Task<IActionResult> CerrarSesion([FromServices] ISesionRepository sesiones,
        [FromServices] TimeProvider timeProvider, CancellationToken cancellationToken)
    {
        var cerrada = await SesionCentral.CerrarAsync(HttpContext, sesiones, timeProvider.GetUtcNow().UtcDateTime, cancellationToken);
        if (cerrada is not null)
            await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.SesionCerrada, ResultadosActividad.Exito,
                cerrada.UsuarioId, Recurso: Request.Path), cancellationToken);
        return NoContent();
    }

    private const string UsuarioAutenticadoKey = "taih.usuario-autenticado";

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
