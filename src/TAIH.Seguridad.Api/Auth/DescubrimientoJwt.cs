using Microsoft.Extensions.Options;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.Api.Auth;

/// <summary>
/// Endpoints públicos para que otros módulos validen nuestros tokens sin compartir secretos.
/// En .NET basta con <c>options.Authority = "http://{host-seguridad}"</c> en AddJwtBearer:
/// el módulo lee /.well-known/openid-configuration, descarga el JWKS y lo refresca solo.
/// </summary>
public static class DescubrimientoJwt
{
    public const string RutaJwks = "/.well-known/jwks.json";
    public const string RutaConfiguracion = "/.well-known/openid-configuration";

    public static IEndpointRouteBuilder MapDescubrimientoJwt(this IEndpointRouteBuilder app)
    {
        app.MapGet(RutaJwks, (HttpContext context, LlaveFirmaJwt llave) =>
        {
            PermitirCache(context);
            return Results.Json(llave.Jwks());
        }).AllowAnonymous().ExcludeFromDescription();

        app.MapGet(RutaConfiguracion, (HttpContext context, IOptions<JwtOptions> opciones, IConfiguration configuration) =>
        {
            // Jwt:UrlPublica fija la dirección cuando la API está detrás de un proxy o balanceador.
            var baseUrl = configuration["Jwt:UrlPublica"]?.TrimEnd('/')
                ?? $"{context.Request.Scheme}://{context.Request.Host}{context.Request.PathBase}";
            PermitirCache(context);
            // Solo anuncia lo que está implementado y probado (ConnectController).
            return Results.Json(new Dictionary<string, object>
            {
                ["issuer"] = opciones.Value.Issuer,
                ["jwks_uri"] = baseUrl + RutaJwks,
                ["authorization_endpoint"] = baseUrl + "/connect/authorize",
                ["token_endpoint"] = baseUrl + "/connect/token",
                ["end_session_endpoint"] = baseUrl + "/connect/logout",
                ["response_types_supported"] = new[] { "code" },
                ["response_modes_supported"] = new[] { "query" },
                ["grant_types_supported"] = new[] { "authorization_code", "client_credentials" },
                ["code_challenge_methods_supported"] = new[] { "S256" },
                ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
                ["scopes_supported"] = new[] { "openid" },
                ["subject_types_supported"] = new[] { "public" },
                ["id_token_signing_alg_values_supported"] = new[] { LlaveFirmaJwt.Algoritmo },
                ["prompt_values_supported"] = new[] { "none", "login" },
                ["authorization_response_iss_parameter_supported"] = true,
                ["claims_supported"] = new[] { "sub", "personalUuid", "rol", "modulo", "client_id", "jti", "iss", "aud", "exp",
                    "nbf", "iat", "auth_time", "nonce", "sid", "preferred_username" }
            });
        }).AllowAnonymous().ExcludeFromDescription();

        return app;
    }

    /// <summary>Es información pública: los módulos pueden guardarla una hora.</summary>
    private static void PermitirCache(HttpContext context)
    {
        context.Response.Headers.CacheControl = "public, max-age=3600";
        context.Response.Headers.Remove("Pragma");
    }
}
