using System.Net;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Api.Auth.Sso;
using TAIH.Seguridad.Application.Aplicaciones;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.Api.Controllers;

/// <summary>
/// Endpoints OAuth 2.0 / OpenID Connect de SEG:
/// <list type="bullet">
/// <item><c>GET /connect/authorize</c>: inicio de sesión único (Authorization Code + PKCE).</item>
/// <item><c>POST /connect/token</c>: canje del código y tokens de servicio (client credentials).</item>
/// <item><c>GET /connect/logout</c>: cierre de la sesión central.</item>
/// </list>
/// </summary>
[Route("connect")]
[ApiExplorerSettings(IgnoreApi = true)]
public sealed class ConnectController(
    IAplicacionClienteRepository aplicaciones,
    ISesionRepository sesiones,
    CodigosAutorizacion codigos,
    JwtTokenIssuer emisor,
    IOptions<JwtOptions> jwt,
    TimeProvider timeProvider,
    IBitacora bitacora,
    ILogger<ConnectController> logger) : Controller
{
    public const string PoliticaToken = "taih-token";

    private DateTime Ahora => timeProvider.GetUtcNow().UtcDateTime;

    [HttpGet("authorize")]
    public async Task<IActionResult> Authorize(
        [FromQuery(Name = "client_id")] string? clientId,
        [FromQuery(Name = "redirect_uri")] string? redirectUri,
        [FromQuery(Name = "response_type")] string? responseType,
        [FromQuery(Name = "scope")] string? scope,
        [FromQuery(Name = "state")] string? state,
        [FromQuery(Name = "nonce")] string? nonce,
        [FromQuery(Name = "code_challenge")] string? codeChallenge,
        [FromQuery(Name = "code_challenge_method")] string? codeChallengeMethod,
        [FromQuery(Name = "prompt")] string? prompt,
        CancellationToken cancellationToken)
    {
        // 1. Mientras no se sepa que la aplicación y la dirección de retorno son legítimas, nunca se redirige
        //    (evita usar a SEG como redirector abierto). Se muestra un error en la propia página de SEG.
        var aplicacion = string.IsNullOrEmpty(clientId) ? null : await aplicaciones.BuscarAsync(clientId, cancellationToken);
        if (aplicacion is not { Activo: true, PermiteAuthorizationCode: true })
            return PaginaError("La aplicación que solicitó el inicio de sesión no está registrada en Seguridad.");
        if (string.IsNullOrEmpty(redirectUri) || !aplicacion.UrisRetorno.Contains(redirectUri, StringComparer.Ordinal))
            return PaginaError("La dirección de regreso no está registrada para esta aplicación.");

        // 2. A partir de aquí los errores regresan a la aplicación, como indica OAuth 2.0.
        if (responseType != "code")
            return RegresarError(redirectUri, state, "unsupported_response_type", "Solo se admite response_type=code.");
        if (codeChallengeMethod != Pkce.MetodoS256 || !Pkce.FormatoValido(codeChallenge))
            return RegresarError(redirectUri, state, "invalid_request", "PKCE es obligatorio: code_challenge con code_challenge_method=S256.");
        if (state?.Length > 500 || nonce?.Length > 500)
            return RegresarError(redirectUri, state, "invalid_request", "state o nonce demasiado largos.");

        var sesion = prompt == "login" ? null : await SesionCentral.ObtenerVigenteAsync(HttpContext, sesiones, Ahora, cancellationToken);
        if (sesion is null)
        {
            if (prompt == "none")
                return RegresarError(redirectUri, state, "login_required", "No hay una sesión activa en Seguridad.");
            if (prompt == "login")
                await SesionCentral.CerrarAsync(HttpContext, sesiones, Ahora, cancellationToken);
            // Se pide iniciar sesión en la pantalla de SEG y después se repite esta misma petición (sin prompt).
            var retorno = QueryHelpers.AddQueryString("/connect/authorize", Request.Query
                .Where(p => p.Key != "prompt")
                .ToDictionary(p => p.Key, p => (string?)p.Value.ToString()));
            return Redirect(QueryHelpers.AddQueryString("/", "returnUrl", retorno));
        }

        // 3. La persona debe tener al menos un rol en el módulo de la aplicación.
        if (!sesion.Usuario.Roles.Any(r => r.Rol.Modulo == aplicacion.Modulo))
        {
            logger.LogWarning("SSO denegado: el usuario {Usuario} no tiene roles en {Modulo}.", sesion.UsuarioId, aplicacion.Modulo);
            await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.AccesoModulo, ResultadosActividad.Denegado,
                sesion.UsuarioId, Recurso: aplicacion.ClientId,
                Detalles: new Dictionary<string, object?> { ["modulo"] = aplicacion.Modulo, ["motivo"] = "SIN_ROL_EN_MODULO" }),
                cancellationToken);
            return RegresarError(redirectUri, state, "access_denied", $"El usuario no tiene acceso al módulo {aplicacion.Modulo}.");
        }
        await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.AccesoModulo, ResultadosActividad.Exito,
            sesion.UsuarioId, Recurso: aplicacion.ClientId,
            Detalles: new Dictionary<string, object?> { ["modulo"] = aplicacion.Modulo }), cancellationToken);

        var scopeEfectivo = string.Join(' ', (scope ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Where(s => s == "openid").Distinct());
        var codigo = codigos.Emitir(expira => new CodigoAutorizacion(aplicacion.ClientId, redirectUri, codeChallenge!,
            sesion.UsuarioId, sesion.Id, nonce, scopeEfectivo, sesion.EmitidaUtc, expira));

        var parametros = new Dictionary<string, string?> { ["code"] = codigo, ["iss"] = jwt.Value.Issuer };
        if (state is not null) parametros["state"] = state;
        return Redirect(QueryHelpers.AddQueryString(redirectUri, parametros));
    }

    [HttpPost("token")]
    [EnableRateLimiting(PoliticaToken)]
    [Consumes("application/x-www-form-urlencoded")]
    public async Task<IActionResult> Token(CancellationToken cancellationToken)
    {
        var form = await Request.ReadFormAsync(cancellationToken);
        var grantType = form["grant_type"].ToString();

        var (aplicacion, errorCliente) = await AutenticarClienteAsync(form, cancellationToken);
        if (errorCliente is not null) return errorCliente;

        return grantType switch
        {
            "client_credentials" => await TokenServicioAsync(aplicacion!, cancellationToken),
            "authorization_code" => await CanjearCodigoAsync(aplicacion!, form, cancellationToken),
            "" => ErrorToken("invalid_request", "Falta grant_type."),
            _ => ErrorToken("unsupported_grant_type", "grant_type admitidos: authorization_code y client_credentials.")
        };
    }

    [HttpGet("logout")]
    public async Task<IActionResult> Logout(
        [FromQuery(Name = "client_id")] string? clientId,
        [FromQuery(Name = "id_token_hint")] string? idTokenHint,
        [FromQuery(Name = "post_logout_redirect_uri")] string? postLogoutRedirectUri,
        [FromQuery(Name = "state")] string? state,
        CancellationToken cancellationToken)
    {
        var cerrada = await SesionCentral.CerrarAsync(HttpContext, sesiones, Ahora, cancellationToken);
        if (cerrada is not null)
            await bitacora.RegistrarAsync(new Actividad(AccionesSeguridad.SesionCerrada, ResultadosActividad.Exito,
                cerrada.UsuarioId, Recurso: clientId ?? Request.Path.Value), cancellationToken);

        if (string.IsNullOrEmpty(postLogoutRedirectUri))
            return Redirect("/?sesion=cerrada");

        // Solo se regresa a direcciones registradas por la aplicación que pide el cierre.
        clientId ??= idTokenHint is null ? null : emisor.LeerIdTokenHint(idTokenHint)?.FindFirst("aud")?.Value;
        var aplicacion = clientId is null ? null : await aplicaciones.BuscarAsync(clientId, cancellationToken);
        if (aplicacion is not { Activo: true } || !aplicacion.UrisCierreSesion.Contains(postLogoutRedirectUri, StringComparer.Ordinal))
            return Redirect("/?sesion=cerrada");

        return Redirect(state is null ? postLogoutRedirectUri : QueryHelpers.AddQueryString(postLogoutRedirectUri, "state", state));
    }

    private async Task<IActionResult> TokenServicioAsync(AplicacionCliente aplicacion, CancellationToken cancellationToken)
    {
        var detalles = new Dictionary<string, object?> { ["modulo"] = aplicacion.Modulo };
        if (!aplicacion.EsConfidencial || !aplicacion.PermiteClientCredentials)
        {
            await RegistrarClienteAsync(AccionesSeguridad.TokenServicio, ResultadosActividad.Denegado, aplicacion.ClientId,
                detalles, cancellationToken);
            return ErrorToken("unauthorized_client", "La aplicación no tiene permitido pedir tokens de servicio.");
        }

        var (token, expira) = emisor.IssueServicio(aplicacion);
        logger.LogInformation("Token de servicio emitido para {ClientId} ({Modulo}).", aplicacion.ClientId, aplicacion.Modulo);
        await RegistrarClienteAsync(AccionesSeguridad.TokenServicio, ResultadosActividad.Exito, aplicacion.ClientId,
            detalles, cancellationToken);
        return Json(new { access_token = token, token_type = "Bearer", expires_in = expira });
    }

    private async Task<IActionResult> CanjearCodigoAsync(AplicacionCliente aplicacion, IFormCollection form,
        CancellationToken cancellationToken)
    {
        if (!aplicacion.PermiteAuthorizationCode)
            return ErrorToken("unauthorized_client", "La aplicación no tiene permitido usar authorization_code.");

        var datos = codigos.Canjear(form["code"].ToString());
        if (datos is null || datos.ClientId != aplicacion.ClientId || datos.RedirectUri != form["redirect_uri"].ToString())
            return await CanjeFallidoAsync(aplicacion, "CODIGO_INVALIDO",
                "El código no es válido, ya se usó, expiró o no corresponde a esta aplicación.", cancellationToken);
        if (!Pkce.Verificar(form["code_verifier"].ToString(), datos.CodeChallenge))
            return await CanjeFallidoAsync(aplicacion, "PKCE_INVALIDO",
                "El code_verifier no corresponde al code_challenge (PKCE).", cancellationToken);

        // La sesión central pudo cerrarse o el usuario bloquearse en estos segundos.
        var sesion = await sesiones.ObtenerAsync(datos.SesionId, cancellationToken);
        if (sesion is null || !sesion.EstaVigente(Ahora) || !sesion.Usuario.Activo || sesion.Usuario.EstaBloqueado(Ahora))
            return await CanjeFallidoAsync(aplicacion, "SESION_NO_VIGENTE",
                "La sesión de Seguridad ya no está vigente.", cancellationToken);

        var (accessToken, expira) = emisor.Issue(sesion.Usuario);
        var respuesta = new Dictionary<string, object>
        {
            ["access_token"] = accessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = expira
        };
        if (datos.Scope.Split(' ').Contains("openid"))
        {
            respuesta["id_token"] = emisor.IssueIdToken(sesion.Usuario, aplicacion.ClientId, datos.Nonce, datos.AuthTimeUtc, sesion.Id, accessToken);
            respuesta["scope"] = "openid";
        }
        return Json(respuesta);
    }

    /// <summary>
    /// Autenticación del cliente en /connect/token:
    /// confidencial con client_secret_basic (cabecera Authorization) o client_secret_post (formulario);
    /// pública solo con client_id (su protección es PKCE).
    /// </summary>
    private async Task<(AplicacionCliente?, IActionResult?)> AutenticarClienteAsync(IFormCollection form,
        CancellationToken cancellationToken)
    {
        string? clientId = form["client_id"].ToString(), secreto = form["client_secret"].ToString();
        var basic = Request.Headers.Authorization.ToString();
        if (basic.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrEmpty(secreto))
                return (null, ErrorToken("invalid_request", "Use un solo método para enviar el secreto del cliente."));
            try
            {
                var partes = Encoding.UTF8.GetString(Convert.FromBase64String(basic[6..].Trim())).Split(':', 2);
                if (partes.Length != 2) throw new FormatException();
                var idBasic = WebUtility.UrlDecode(partes[0]);
                if (!string.IsNullOrEmpty(clientId) && clientId != idBasic)
                    return (null, ErrorToken("invalid_request", "client_id no coincide con la cabecera Authorization."));
                clientId = idBasic;
                secreto = WebUtility.UrlDecode(partes[1]);
            }
            catch (FormatException)
            {
                return (null, ClienteInvalido());
            }
        }

        if (string.IsNullOrEmpty(clientId)) return (null, ClienteInvalido());
        var aplicacion = await aplicaciones.BuscarAsync(clientId, cancellationToken);
        if (aplicacion is not { Activo: true })
        {
            await RegistrarClienteAsync(AccionesSeguridad.AutenticacionCliente, ResultadosActividad.Fallo, clientId,
                new Dictionary<string, object?> { ["motivo"] = "CLIENTE_DESCONOCIDO" }, cancellationToken);
            return (null, ClienteInvalido());
        }

        var autenticado = aplicacion.EsConfidencial
            ? SecretoCliente.Verificar(aplicacion.SecretoHash, secreto)
            : string.IsNullOrEmpty(secreto);
        if (!autenticado)
        {
            logger.LogWarning("Autenticación de cliente fallida para {ClientId} desde {Ip}.", clientId, HttpContext.Connection.RemoteIpAddress);
            await RegistrarClienteAsync(AccionesSeguridad.AutenticacionCliente, ResultadosActividad.Fallo, clientId,
                new Dictionary<string, object?> { ["motivo"] = "SECRETO_INCORRECTO", ["modulo"] = aplicacion.Modulo },
                cancellationToken);
            return (null, ClienteInvalido());
        }
        return (aplicacion, null);
    }

    /// <summary>Actividad de una aplicación (no de una persona): el actor es su client_id.</summary>
    private Task RegistrarClienteAsync(string accion, string resultado, string clientId,
        IReadOnlyDictionary<string, object?> detalles, CancellationToken cancellationToken) =>
        bitacora.RegistrarAsync(new Actividad(accion, resultado, ActorExternoId: clientId, Recurso: Request.Path.Value,
            Detalles: detalles, TipoActor: TiposActor.Servicio), cancellationToken);

    private async Task<IActionResult> CanjeFallidoAsync(AplicacionCliente aplicacion, string motivo, string descripcion,
        CancellationToken cancellationToken)
    {
        await RegistrarClienteAsync(AccionesSeguridad.CanjeCodigo, ResultadosActividad.Fallo, aplicacion.ClientId,
            new Dictionary<string, object?> { ["motivo"] = motivo, ["modulo"] = aplicacion.Modulo }, cancellationToken);
        return ErrorToken("invalid_grant", descripcion);
    }

    private IActionResult ClienteInvalido()
    {
        Response.Headers.WWWAuthenticate = "Basic realm=\"hospital-seguridad\"";
        return new ObjectResult(new { error = "invalid_client", error_description = "Cliente desconocido o secreto incorrecto." })
        { StatusCode = StatusCodes.Status401Unauthorized };
    }

    private static IActionResult ErrorToken(string error, string descripcion) =>
        new BadRequestObjectResult(new { error, error_description = descripcion });

    private RedirectResult RegresarError(string redirectUri, string? state, string error, string descripcion)
    {
        var parametros = new Dictionary<string, string?> { ["error"] = error, ["error_description"] = descripcion, ["iss"] = jwt.Value.Issuer };
        if (state is not null) parametros["state"] = state;
        return Redirect(QueryHelpers.AddQueryString(redirectUri, parametros));
    }

    private ContentResult PaginaError(string mensaje) => new()
    {
        StatusCode = StatusCodes.Status400BadRequest,
        ContentType = "text/html; charset=utf-8",
        Content = "<!DOCTYPE html><html lang=\"es\"><meta charset=\"utf-8\"><title>Seguridad - Error de inicio de sesión</title>" +
                  $"<h1>No se pudo iniciar sesión</h1><p>{WebUtility.HtmlEncode(mensaje)}</p>" +
                  "<p>Avise al equipo del módulo que lo envió aquí.</p><p><a href=\"/\">Ir al portal de Seguridad</a></p></html>"
    };
}
