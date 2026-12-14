using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using TAIH.Seguridad.SecurityLibrary;

namespace TAIH.Seguridad.UnitTests;

/// <summary>Prueba la librería con un servidor en memoria, sin base de datos.</summary>
public sealed class ProteccionTests
{
    private static async Task<WebApplication> CrearAppAsync(params (string Clave, string Valor)[] config)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(config.Select(c =>
            new KeyValuePair<string, string?>($"Seguridad:Proteccion:{c.Clave}", c.Valor)));
        builder.Services.AddTaihProteccion(builder.Configuration);
        var app = builder.Build();
        app.UseTaihProteccion();
        app.MapGet("/", () => "ok");
        app.MapPost("/api/login", () => "ok").RequireRateLimiting(TaihProteccion.PoliticaLogin);
        await app.StartAsync();
        return app;
    }

    [Fact]
    public async Task Login_Responde429AlPasarElLimitePorMinuto()
    {
        await using var app = await CrearAppAsync(("LoginPorMinutoPorIp", "3"));
        var client = app.GetTestClient();

        for (var i = 0; i < 3; i++)
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/login", null)).StatusCode);

        var bloqueada = await client.PostAsync("/api/login", null);
        Assert.Equal(HttpStatusCode.TooManyRequests, bloqueada.StatusCode);
        Assert.Contains("DEMASIADAS_PETICIONES", await bloqueada.Content.ReadAsStringAsync());
        Assert.True(bloqueada.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task Login_AbrirLaPaginaNoGastaIntentos()
    {
        await using var app = await CrearAppAsync(("LoginPorMinutoPorIp", "1"));
        app.MapGet("/api/login", () => "pagina").RequireRateLimiting(TaihProteccion.PoliticaLogin);
        var client = app.GetTestClient();

        for (var i = 0; i < 5; i++)
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/login")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/login", null)).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.PostAsync("/api/login", null)).StatusCode);
    }

    [Fact]
    public async Task Paginas_SinScriptsYApi_SinNada()
    {
        await using var app = await CrearAppAsync();
        app.MapGet("/api/x", () => "{}");
        var client = app.GetTestClient();

        var pagina = (await client.GetAsync("/")).Headers.GetValues("Content-Security-Policy").Single();
        var api = (await client.GetAsync("/api/x")).Headers.GetValues("Content-Security-Policy").Single();

        Assert.Contains("script-src 'self'", pagina);
        Assert.DoesNotContain("unsafe-inline", pagina);
        Assert.Contains("connect-src 'self'", pagina);
        Assert.Contains("form-action 'none'", api);
        Assert.DoesNotContain("style-src", api);
    }

    [Fact]
    public async Task LimiteGlobal_ProtegeCualquierEndpoint()
    {
        await using var app = await CrearAppAsync(("PeticionesPorMinutoPorIp", "5"));
        var client = app.GetTestClient();

        var codigos = new List<HttpStatusCode>();
        for (var i = 0; i < 8; i++) codigos.Add((await client.GetAsync("/")).StatusCode);

        Assert.Equal(5, codigos.Count(c => c == HttpStatusCode.OK));
        Assert.Equal(3, codigos.Count(c => c == HttpStatusCode.TooManyRequests));
    }

    [Fact]
    public async Task Respuestas_LlevanCabecerasDeSeguridad()
    {
        await using var app = await CrearAppAsync();
        var response = await app.GetTestClient().GetAsync("/");

        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
        Assert.True(response.Headers.CacheControl!.NoStore);
    }

    [Theory]
    [InlineData("192.168.10.25", HttpStatusCode.OK)]
    [InlineData("::ffff:192.168.10.25", HttpStatusCode.OK)]
    [InlineData("127.0.0.1", HttpStatusCode.OK)]
    [InlineData("8.8.8.8", HttpStatusCode.Forbidden)]
    public async Task FiltroRed_SoloAceptaLaRedDelHospital(string ip, HttpStatusCode esperado)
    {
        await using var app = await CrearAppAsync(("RedesPermitidas:0", "192.168.0.0/16"));
        var context = await app.GetTestServer().SendAsync(c =>
        {
            c.Request.Method = HttpMethods.Get;
            c.Request.Path = "/";
            c.Connection.RemoteIpAddress = IPAddress.Parse(ip);
        });

        Assert.Equal((int)esperado, context.Response.StatusCode);
    }

    [Fact]
    public void FiltroRed_RechazaConfiguracionInvalida()
    {
        Assert.Throws<InvalidOperationException>(() => FiltroRed.ParsearRedes(["192.168.0.0/99"]));
    }

    // --- Proxy inverso (H16) ---

    private const string Proxy = "10.0.0.5";

    private static Task<HttpContext> DesdeAsync(WebApplication app, string ipConexion, string? reenviadoPara,
        string metodo = "GET", string ruta = "/ip") =>
        app.GetTestServer().SendAsync(c =>
        {
            c.Request.Method = metodo;
            c.Request.Path = ruta;
            c.Connection.RemoteIpAddress = IPAddress.Parse(ipConexion);
            if (reenviadoPara is not null) c.Request.Headers["X-Forwarded-For"] = reenviadoPara;
        });

    private static async Task<string> CuerpoAsync(HttpContext contexto)
    {
        // El TestServer entrega el cuerpo como un flujo de solo lectura, ya al inicio.
        return await new StreamReader(contexto.Response.Body).ReadToEndAsync();
    }

    private static async Task<WebApplication> CrearAppConIpAsync(params (string Clave, string Valor)[] config)
    {
        var app = await CrearAppAsync(config);
        app.MapGet("/ip", (HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "");
        return app;
    }

    [Fact]
    public async Task ProxyConfiable_LaIpEsLaDelCliente()
    {
        await using var app = await CrearAppConIpAsync(("ProxiesConfiables:0", Proxy));

        Assert.Equal("192.168.10.25", await CuerpoAsync(await DesdeAsync(app, Proxy, "192.168.10.25")));
        // La conexión IPv4 puede llegar como ::ffff:a.b.c.d.
        Assert.Equal("192.168.10.26", await CuerpoAsync(await DesdeAsync(app, "::ffff:" + Proxy, "192.168.10.26")));
    }

    [Fact]
    public async Task ProxyConfiable_SoloSeTomaElUltimoSalto()
    {
        await using var app = await CrearAppConIpAsync(("ProxiesConfiables:0", Proxy));

        // El cliente inventa "1.2.3.4"; el proxy agrega su IP real al final.
        Assert.Equal("192.168.10.25", await CuerpoAsync(await DesdeAsync(app, Proxy, "1.2.3.4, 192.168.10.25")));
    }

    [Fact]
    public async Task SinProxyConfigurado_SeIgnoraXForwardedFor()
    {
        await using var app = await CrearAppConIpAsync();

        Assert.Equal("192.168.10.25", await CuerpoAsync(await DesdeAsync(app, "192.168.10.25", "8.8.8.8")));
    }

    [Fact]
    public async Task ProxyConfiable_UnEquipoQueNoEsElProxyNoPuedeFalsificarSuIp()
    {
        await using var app = await CrearAppConIpAsync(("ProxiesConfiables:0", Proxy));

        Assert.Equal("192.168.10.99", await CuerpoAsync(await DesdeAsync(app, "192.168.10.99", "8.8.8.8")));
    }

    [Fact]
    public async Task ProxyConfiable_CadaClienteTieneSuPropioLimiteDeLogin()
    {
        await using var app = await CrearAppAsync(("ProxiesConfiables:0", Proxy), ("LoginPorMinutoPorIp", "1"));

        // Todo llega desde el proxy, pero cada cliente gasta su propio intento.
        Assert.Equal(200, (await DesdeAsync(app, Proxy, "192.168.10.1", "POST", "/api/login")).Response.StatusCode);
        Assert.Equal(200, (await DesdeAsync(app, Proxy, "192.168.10.2", "POST", "/api/login")).Response.StatusCode);
        Assert.Equal(429, (await DesdeAsync(app, Proxy, "192.168.10.1", "POST", "/api/login")).Response.StatusCode);
    }

    [Fact]
    public async Task ProxyConfiable_ElFiltroDeRedRevisaAlCliente()
    {
        await using var app = await CrearAppConIpAsync(("ProxiesConfiables:0", Proxy), ("RedesPermitidas:0", "192.168.0.0/16"));

        Assert.Equal(200, (await DesdeAsync(app, Proxy, "192.168.10.25")).Response.StatusCode);
        Assert.Equal(403, (await DesdeAsync(app, Proxy, "8.8.8.8")).Response.StatusCode);
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("no-es-ip")]
    [InlineData("10.0.0.0/99")]
    public void ProxiesConfiables_RechazaConfiguracionInvalida(string valor)
    {
        Assert.Throws<InvalidOperationException>(() => ProxiesConfiables.Parsear([valor]));
    }
}
