using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Api.Auth.Sso;

/// <summary>
/// Sesión central del SSO: una cookie HttpOnly de SEG que solo guarda el Id de la sesión.
/// JavaScript no la puede leer, solo viaja a SEG, y SEG la revisa contra la base en cada uso.
/// </summary>
public static class SesionCentral
{
    public const string Esquema = "SegSesion";
    public const string NombreCookie = "taih_seg_sesion";
    public static readonly TimeSpan Duracion = TimeSpan.FromHours(8);

    public static void Configurar(CookieAuthenticationOptions options)
    {
        options.Cookie.Name = NombreCookie;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;               // viaja en la redirección de /connect/authorize
        options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest; // Secure en cuanto se use HTTPS
        options.Cookie.Path = "/";
        options.ExpireTimeSpan = Duracion;
        options.SlidingExpiration = false;
        // SEG decide las redirecciones; la cookie nunca redirige por su cuenta.
        options.Events.OnRedirectToLogin = context => { context.Response.StatusCode = 401; return Task.CompletedTask; };
        options.Events.OnRedirectToAccessDenied = context => { context.Response.StatusCode = 403; return Task.CompletedTask; };
    }

    public static async Task<SesionUsuario> IniciarAsync(HttpContext http, ISesionRepository repositorio, Guid usuarioId,
        DateTime ahoraUtc, CancellationToken cancellationToken)
    {
        // Si ya había una sesión en este navegador, se revoca: una sesión por inicio de sesión.
        // La cookie nueva reemplaza a la anterior (no hace falta borrarla antes).
        await RevocarAsync(http, repositorio, ahoraUtc, cancellationToken);

        var sesion = new SesionUsuario(usuarioId, ahoraUtc, Duracion,
            http.Connection.RemoteIpAddress?.ToString(), http.Request.Headers.UserAgent.ToString());
        await repositorio.CrearAsync(sesion, cancellationToken);

        var identidad = new ClaimsIdentity([new Claim("sid", sesion.Id.ToString()), new Claim("sub", usuarioId.ToString())], Esquema);
        await http.SignInAsync(Esquema, new ClaimsPrincipal(identidad), new AuthenticationProperties
        {
            IsPersistent = false,                 // cookie de sesión del navegador
            ExpiresUtc = sesion.ExpiraUtc,
            AllowRefresh = false
        });
        return sesion;
    }

    /// <summary>La sesión del navegador, solo si sigue vigente y el usuario puede entrar (activo y sin bloqueo).</summary>
    public static async Task<SesionUsuario?> ObtenerVigenteAsync(HttpContext http, ISesionRepository repositorio,
        DateTime ahoraUtc, CancellationToken cancellationToken)
    {
        var resultado = await http.AuthenticateAsync(Esquema);
        if (!resultado.Succeeded || !Guid.TryParse(resultado.Principal?.FindFirst("sid")?.Value, out var sesionId))
            return null;

        var sesion = await repositorio.ObtenerAsync(sesionId, cancellationToken);
        if (sesion is null || !sesion.EstaVigente(ahoraUtc) || !sesion.Usuario.Activo || sesion.Usuario.EstaBloqueado(ahoraUtc))
            return null;
        return sesion;
    }

    /// <summary>Cierra la sesión del navegador. Devuelve la sesión revocada, o null si no había una.</summary>
    public static async Task<SesionUsuario?> CerrarAsync(HttpContext http, ISesionRepository repositorio, DateTime ahoraUtc,
        CancellationToken cancellationToken)
    {
        var revocada = await RevocarAsync(http, repositorio, ahoraUtc, cancellationToken);
        await http.SignOutAsync(Esquema);
        return revocada;
    }

    private static async Task<SesionUsuario?> RevocarAsync(HttpContext http, ISesionRepository repositorio, DateTime ahoraUtc,
        CancellationToken cancellationToken)
    {
        var resultado = await http.AuthenticateAsync(Esquema);
        if (!resultado.Succeeded || !Guid.TryParse(resultado.Principal?.FindFirst("sid")?.Value, out var sesionId))
            return null;

        var sesion = await repositorio.ObtenerAsync(sesionId, cancellationToken);
        if (sesion is null) return null;
        sesion.Revocar(ahoraUtc);
        await repositorio.GuardarCambiosAsync(cancellationToken);
        return sesion;
    }
}
