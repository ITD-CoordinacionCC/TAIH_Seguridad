using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace TAIH.Seguridad.IntegrationTests;

/// <summary>Flujos OAuth 2.0 / OpenID Connect contra la API real y PostgreSQL.</summary>
[Collection(PostgresApiCollection.Name)]
public sealed class SsoYTokensServicioTests(PostgresApiFixture fixture)
{
    private const string Retorno = "http://127.0.0.1:59999/signin-oidc";
    private const string RetornoCierre = "http://127.0.0.1:59999/";

    [PostgresFact]
    public async Task ClientCredentials_EmiteTokenDeServicioYRechazaSecretoIncorrectoORotado()
    {
        var (clientId, secreto) = await RegistrarAsync("URG", sso: false, servicio: true);

        // client_secret_basic
        using var respuesta = await PedirTokenAsync(new() { ["grant_type"] = "client_credentials" }, clientId, secreto);
        Assert.Equal(HttpStatusCode.OK, respuesta.StatusCode);
        using var json = JsonDocument.Parse(await respuesta.Content.ReadAsStringAsync());
        var token = new JwtSecurityTokenHandler().ReadJwtToken(json.RootElement.GetProperty("access_token").GetString());
        Assert.Equal("RS256", token.Header.Alg);
        Assert.Equal(clientId, token.Subject);
        Assert.Contains(token.Claims, c => c.Type == "rol" && c.Value == "SERVICIO");
        Assert.Contains(token.Claims, c => c.Type == "modulo" && c.Value == "URG");
        Assert.DoesNotContain(token.Claims, c => c.Type == "personalUuid");
        Assert.Equal("hospital-api", token.Audiences.Single());

        // client_secret_post también funciona.
        using var porFormulario = await PedirTokenAsync(new()
        {
            ["grant_type"] = "client_credentials", ["client_id"] = clientId, ["client_secret"] = secreto
        });
        Assert.Equal(HttpStatusCode.OK, porFormulario.StatusCode);

        using var malo = await PedirTokenAsync(new() { ["grant_type"] = "client_credentials" }, clientId, secreto + "x");
        Assert.Equal(HttpStatusCode.Unauthorized, malo.StatusCode);
        Assert.Contains("invalid_client", await malo.Content.ReadAsStringAsync());

        // Al rotar, el secreto anterior deja de servir de inmediato.
        using var rotar = new HttpRequestMessage(HttpMethod.Post, $"/api/aplicaciones/{clientId}/secreto");
        rotar.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword));
        using var rotado = await fixture.Client.SendAsync(rotar);
        Assert.Equal(HttpStatusCode.OK, rotado.StatusCode);
        var nuevo = JsonDocument.Parse(await rotado.Content.ReadAsStringAsync()).RootElement.GetProperty("data").GetProperty("clientSecret").GetString()!;
        using var anterior = await PedirTokenAsync(new() { ["grant_type"] = "client_credentials" }, clientId, secreto);
        Assert.Equal(HttpStatusCode.Unauthorized, anterior.StatusCode);
        using var actual = await PedirTokenAsync(new() { ["grant_type"] = "client_credentials" }, clientId, nuevo);
        Assert.Equal(HttpStatusCode.OK, actual.StatusCode);
    }

    [PostgresFact]
    public async Task AplicacionSoloSso_NoPuedePedirTokenDeServicio()
    {
        var (clientId, secreto) = await RegistrarAsync("URG", sso: true, servicio: false);
        using var respuesta = await PedirTokenAsync(new() { ["grant_type"] = "client_credentials" }, clientId, secreto);
        Assert.Equal(HttpStatusCode.BadRequest, respuesta.StatusCode);
        Assert.Contains("unauthorized_client", await respuesta.Content.ReadAsStringAsync());
    }

    [PostgresFact]
    public async Task Sso_FlujoCompleto_SinVolverAEscribirLaContrasena()
    {
        var (clientId, secreto) = await RegistrarAsync("URG", sso: true, servicio: false);
        using var navegador = Navegador();
        var (verifier, challenge) = NuevoPkce();

        // 1. Sin sesión: SEG manda a su pantalla de login y guarda la petición para regresar.
        using (var sinSesion = await navegador.GetAsync(UrlAutorizar(clientId, challenge, "estado-1", "nonce-1")))
        {
            Assert.Equal(HttpStatusCode.Redirect, sinSesion.StatusCode);
            var destino = sinSesion.Headers.Location!.OriginalString;
            Assert.StartsWith("/?returnUrl=", destino);
            Assert.StartsWith("/connect/authorize?", QueryHelpers.ParseQuery(destino[2..])["returnUrl"].ToString());
        }

        // 2. prompt=none sin sesión: regresa a la aplicación con login_required (sin mostrar pantalla).
        using (var silencioso = await navegador.GetAsync(UrlAutorizar(clientId, challenge, "estado-1", null) + "&prompt=none"))
        {
            var query = Parametros(silencioso);
            Assert.Equal("login_required", query["error"]);
            Assert.Equal("estado-1", query["state"]);
        }

        // 3. La persona inicia sesión UNA vez en SEG (cookie HttpOnly de sesión central).
        using (var sesion = await navegador.PostAsJsonAsync("/api/auth/sesion",
                   new { nombreUsuario = fixture.WorkerUsername, password = fixture.WorkerPassword }))
        {
            Assert.Equal(HttpStatusCode.OK, sesion.StatusCode);
            var cookie = sesion.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("taih_seg_sesion="));
            Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        }

        // 4. Con sesión, /connect/authorize regresa directo con el código: no se pide la contraseña.
        string codigo;
        using (var autorizado = await navegador.GetAsync(UrlAutorizar(clientId, challenge, "estado-2", "nonce-2")))
        {
            Assert.StartsWith(Retorno + "?", autorizado.Headers.Location!.OriginalString);
            var query = Parametros(autorizado);
            Assert.Equal("estado-2", query["state"]);
            Assert.Equal("hospital-seguridad", query["iss"]);
            codigo = query["code"]!;
        }

        // 5. El backend de la aplicación canjea el código con su secreto y el code_verifier.
        using var canje = await PedirTokenAsync(new()
        {
            ["grant_type"] = "authorization_code", ["code"] = codigo, ["redirect_uri"] = Retorno, ["code_verifier"] = verifier
        }, clientId, secreto);
        Assert.Equal(HttpStatusCode.OK, canje.StatusCode);
        using var tokens = JsonDocument.Parse(await canje.Content.ReadAsStringAsync());
        var access = new JwtSecurityTokenHandler().ReadJwtToken(tokens.RootElement.GetProperty("access_token").GetString());
        Assert.Contains(access.Claims, c => c.Type == "rol" && c.Value == "URG_MEDICO");
        Assert.Contains(access.Claims, c => c.Type == "personalUuid");

        var idToken = tokens.RootElement.GetProperty("id_token").GetString()!;
        var jwks = new JsonWebKeySet(await fixture.Client.GetStringAsync("/.well-known/jwks.json"));
        var principal = new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(idToken, new TokenValidationParameters
        {
            ValidIssuer = "hospital-seguridad", ValidAudience = clientId, IssuerSigningKeys = jwks.GetSigningKeys(), ValidAlgorithms = ["RS256"]
        }, out _);
        Assert.Equal("nonce-2", principal.FindFirst("nonce")?.Value);
        Assert.Equal(fixture.WorkerUsername, principal.FindFirst("preferred_username")?.Value);

        // 6. El código es de un solo uso.
        using var repetido = await PedirTokenAsync(new()
        {
            ["grant_type"] = "authorization_code", ["code"] = codigo, ["redirect_uri"] = Retorno, ["code_verifier"] = verifier
        }, clientId, secreto);
        Assert.Contains("invalid_grant", await repetido.Content.ReadAsStringAsync());

        // 7. Un código robado no sirve sin el code_verifier correcto (PKCE).
        using (var otro = await navegador.GetAsync(UrlAutorizar(clientId, challenge, "estado-3", null)))
        {
            using var sinVerifier = await PedirTokenAsync(new()
            {
                ["grant_type"] = "authorization_code", ["code"] = Parametros(otro)["code"]!, ["redirect_uri"] = Retorno,
                ["code_verifier"] = NuevoPkce().Verifier
            }, clientId, secreto);
            Assert.Contains("invalid_grant", await sinVerifier.Content.ReadAsStringAsync());
        }

        // 8. Cerrar sesión en SEG cierra el SSO: el siguiente authorize vuelve a pedir login.
        using (var salida = await navegador.GetAsync($"/connect/logout?client_id={clientId}&post_logout_redirect_uri={Uri.EscapeDataString(RetornoCierre)}&state=adios"))
            Assert.Equal(RetornoCierre + "?state=adios", salida.Headers.Location!.OriginalString);
        using (var despues = await navegador.GetAsync(UrlAutorizar(clientId, challenge, "estado-4", null)))
            Assert.StartsWith("/?returnUrl=", despues.Headers.Location!.OriginalString);
    }

    [PostgresFact]
    public async Task Sso_UsuarioSinRolEnElModulo_RecibeAccessDenied()
    {
        var (clientId, _) = await RegistrarAsync("URG", sso: true, servicio: false);
        using var navegador = Navegador();
        using (await navegador.PostAsJsonAsync("/api/auth/sesion",
                   new { nombreUsuario = fixture.OtherModuleUsername, password = fixture.OtherModulePassword })) { }

        using var respuesta = await navegador.GetAsync(UrlAutorizar(clientId, NuevoPkce().Challenge, "s", null));
        Assert.Equal("access_denied", Parametros(respuesta)["error"]);
        Assert.DoesNotContain("code=", respuesta.Headers.Location!.Query);
    }

    [PostgresFact]
    public async Task Sso_DireccionDeRetornoNoRegistrada_NoRedirige()
    {
        var (clientId, _) = await RegistrarAsync("URG", sso: true, servicio: false);
        using var navegador = Navegador();
        var url = $"/connect/authorize?client_id={clientId}&response_type=code&redirect_uri={Uri.EscapeDataString("https://atacante.example/robar")}" +
                  $"&code_challenge={NuevoPkce().Challenge}&code_challenge_method=S256";
        using var respuesta = await navegador.GetAsync(url);
        Assert.Equal(HttpStatusCode.BadRequest, respuesta.StatusCode);
        Assert.Null(respuesta.Headers.Location);

        // Sin PKCE: error de vuelta a la aplicación, nunca un código.
        using var sinPkce = await navegador.GetAsync($"/connect/authorize?client_id={clientId}&response_type=code&redirect_uri={Uri.EscapeDataString(Retorno)}&state=x");
        Assert.Equal("invalid_request", Parametros(sinPkce)["error"]);
    }

    [PostgresFact]
    public async Task TokenEndpoint_PermiteCorsSoloAOrigenesRegistrados()
    {
        await RegistrarAsync("URG", sso: true, servicio: false);
        foreach (var (origen, permitido) in new[] { ("http://127.0.0.1:59999", true), ("https://atacante.example", false) })
        {
            using var preflight = new HttpRequestMessage(HttpMethod.Options, "/connect/token");
            preflight.Headers.Add("Origin", origen);
            preflight.Headers.Add("Access-Control-Request-Method", "POST");
            using var respuesta = await fixture.Client.SendAsync(preflight);
            Assert.Equal(permitido, respuesta.Headers.TryGetValues("Access-Control-Allow-Origin", out var valores) && valores.Single() == origen);
            Assert.False(respuesta.Headers.Contains("Access-Control-Allow-Credentials"));
        }
    }

    private async Task<(string ClientId, string Secreto)> RegistrarAsync(string modulo, bool sso, bool servicio)
    {
        var clientId = $"it-{Guid.NewGuid():N}"[..30];
        using var peticion = new HttpRequestMessage(HttpMethod.Post, "/api/aplicaciones")
        {
            Content = JsonContent.Create(new
            {
                clientId, nombre = "Prueba de integración", modulo, tipo = "CONFIDENCIAL",
                permiteClientCredentials = servicio, permiteAuthorizationCode = sso,
                urisRetorno = sso ? new[] { Retorno } : [],
                urisCierreSesion = sso ? new[] { RetornoCierre } : [],
                urlInicio = (string?)null
            })
        };
        peticion.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword));
        using var respuesta = await fixture.Client.SendAsync(peticion);
        Assert.Equal(HttpStatusCode.Created, respuesta.StatusCode);
        using var json = JsonDocument.Parse(await respuesta.Content.ReadAsStringAsync());
        return (clientId, json.RootElement.GetProperty("data").GetProperty("clientSecret").GetString()!);
    }

    private async Task<HttpResponseMessage> PedirTokenAsync(Dictionary<string, string> formulario, string? clientId = null, string? secreto = null)
    {
        var peticion = new HttpRequestMessage(HttpMethod.Post, "/connect/token") { Content = new FormUrlEncodedContent(formulario) };
        if (clientId is not null)
            peticion.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Uri.EscapeDataString(clientId)}:{Uri.EscapeDataString(secreto!)}")));
        return await fixture.Client.SendAsync(peticion);
    }

    /// <summary>Un "navegador": guarda cookies y no sigue redirecciones, para revisarlas.</summary>
    private HttpClient Navegador() =>
        new(new HttpClientHandler { CookieContainer = new CookieContainer(), AllowAutoRedirect = false, UseCookies = true })
        { BaseAddress = fixture.Client.BaseAddress };

    private static string UrlAutorizar(string clientId, string challenge, string state, string? nonce) =>
        QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
        {
            ["client_id"] = clientId, ["response_type"] = "code", ["redirect_uri"] = Retorno, ["scope"] = "openid",
            ["state"] = state, ["nonce"] = nonce, ["code_challenge"] = challenge, ["code_challenge_method"] = "S256"
        }.Where(p => p.Value is not null));

    private static Dictionary<string, string?> Parametros(HttpResponseMessage respuesta) =>
        QueryHelpers.ParseQuery(respuesta.Headers.Location!.Query).ToDictionary(p => p.Key, p => (string?)p.Value.ToString());

    private static (string Verifier, string Challenge) NuevoPkce()
    {
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        return (verifier, Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }
}
