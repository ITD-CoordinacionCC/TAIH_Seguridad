using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using IPNetwork = System.Net.IPNetwork;   // HttpOverrides tiene otro IPNetwork, obsoleto
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace TAIH.Seguridad.SecurityLibrary;

/// <summary>
/// Punto de entrada de la librería. Uso en cualquier módulo:
/// <code>
/// builder.Services.AddTaihProteccion(builder.Configuration);
/// ...
/// app.UseTaihProteccion();          // antes de UseAuthentication
/// app.MapPost("/login", ...).RequireRateLimiting(TaihProteccion.PoliticaLogin);
/// </code>
/// </summary>
public static class TaihProteccion
{
    public const string PoliticaLogin = "taih-login";
    public const string PoliticaCors = "taih-cors";

    public static IServiceCollection AddTaihProteccion(this IServiceCollection services, IConfiguration configuration)
    {
        var opciones = configuration.GetSection(OpcionesProteccion.Seccion).Get<OpcionesProteccion>() ?? new OpcionesProteccion();
        var redes = FiltroRed.ParsearRedes(opciones.RedesPermitidas);
        services.AddSingleton(opciones);
        services.AddSingleton(new FiltroRed(redes));

        var proxies = ProxiesConfiables.Parsear(opciones.ProxiesConfiables);
        if (proxies.Count > 0)
        {
            services.Configure<ForwardedHeadersOptions>(reenvio =>
            {
                reenvio.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
                // Un solo salto: se toma la IP que agregó el proxy de confianza, no las que el cliente haya inventado antes.
                reenvio.ForwardLimit = 1;
                reenvio.RequireHeaderSymmetry = false;
                // Por defecto ASP.NET confía en el loopback; aquí solo en los proxies configurados.
                reenvio.KnownProxies.Clear();
                reenvio.KnownIPNetworks.Clear();
                foreach (var red in proxies) reenvio.KnownIPNetworks.Add(red);
            });
        }

        services.Configure<KestrelServerOptions>(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = opciones.TamanoMaximoCuerpoBytes;
            kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(opciones.SegundosMaximosCabeceras);
        });

        services.AddRateLimiter(limiter =>
        {
            limiter.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            limiter.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
                RateLimitPartition.GetFixedWindowLimiter(ClaveIp(context), _ => VentanaPorMinuto(opciones.PeticionesPorMinutoPorIp)));
            // Solo cuentan los envíos de credenciales (POST); abrir la pantalla de login no gasta intentos.
            limiter.AddPolicy(PoliticaLogin, context => HttpMethods.IsPost(context.Request.Method)
                ? RateLimitPartition.GetFixedWindowLimiter(ClaveIp(context), _ => VentanaPorMinuto(opciones.LoginPorMinutoPorIp))
                : RateLimitPartition.GetNoLimiter("sin-limite"));
            limiter.OnRejected = async (rejected, cancellationToken) =>
            {
                var http = rejected.HttpContext;
                if (rejected.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                    http.Response.Headers.RetryAfter = ((int)Math.Ceiling(retryAfter.TotalSeconds)).ToString();
                http.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(typeof(TaihProteccion))
                    .LogWarning("Límite de peticiones excedido. IP {Ip}, ruta {Ruta}", ClaveIp(http), http.Request.Path.Value);
                if (EsPagina(http, opciones))
                {
                    // Un navegador recibe una página legible en lugar de JSON.
                    http.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    http.Response.ContentType = "text/html; charset=utf-8";
                    await http.Response.WriteAsync(
                        "<!DOCTYPE html><html lang=\"es\"><meta charset=\"utf-8\"><title>Demasiados intentos</title>" +
                        "<p>Demasiados intentos. Espere un minuto y vuelva a intentarlo.</p><p><a href=\"/\">Volver</a></p></html>",
                        cancellationToken);
                    return;
                }
                await EscribirErrorAsync(http, StatusCodes.Status429TooManyRequests, "DEMASIADAS_PETICIONES",
                    "Too Many Requests", "Se excedió el límite de peticiones. Intente más tarde.", cancellationToken);
            };
        });

        if (opciones.OrigenesPermitidos.Length > 0)
        {
            services.AddCors(cors => cors.AddPolicy(PoliticaCors, policy => policy
                .WithOrigins(opciones.OrigenesPermitidos)
                .WithMethods("GET", "POST", "PUT", "PATCH", "DELETE")
                .WithHeaders("Authorization", "Content-Type")
                .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));
        }

        return services;
    }

    /// <summary>Registra los middlewares. Llamar antes de UseAuthentication/UseAuthorization.</summary>
    public static IApplicationBuilder UseTaihProteccion(this IApplicationBuilder app)
    {
        var opciones = app.ApplicationServices.GetRequiredService<OpcionesProteccion>();
        // Primero: el resto (filtro de red, límites, bitácora) debe ver la IP real del cliente.
        if (opciones.ProxiesConfiables.Any(p => !string.IsNullOrWhiteSpace(p))) app.UseForwardedHeaders();
        app.UseMiddleware<CabecerasSeguridadMiddleware>();
        app.UseMiddleware<FiltroRedMiddleware>();
        if (opciones.OrigenesPermitidos.Length > 0) app.UseCors(PoliticaCors);
        app.UseRateLimiter();
        return app;
    }

    internal static bool EsPagina(HttpContext context, OpcionesProteccion opciones) =>
        !opciones.RutasApi.Any(ruta => context.Request.Path.StartsWithSegments(ruta, StringComparison.OrdinalIgnoreCase));

    internal static string ClaveIp(HttpContext context) =>
        FiltroRed.Normalizar(context.Connection.RemoteIpAddress)?.ToString() ?? "desconocida";

    private static FixedWindowRateLimiterOptions VentanaPorMinuto(int permitidas) => new()
    {
        PermitLimit = Math.Max(1, permitidas),
        Window = TimeSpan.FromMinutes(1),
        QueueLimit = 0,
        AutoReplenishment = true
    };

    internal static Task EscribirErrorAsync(HttpContext context, int status, string code, string title, string detail,
        CancellationToken cancellationToken = default)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";
        return context.Response.WriteAsJsonAsync(new
        {
            errors = new[] { new { code, title, detail, status } }
        }, cancellationToken);
    }
}

/// <summary>Cabeceras contra XSS, clickjacking, sniffing y caché de tokens.</summary>
public sealed class CabecerasSeguridadMiddleware(RequestDelegate next, OpcionesProteccion opciones)
{
    public Task InvokeAsync(HttpContext context)
    {
        var headers = context.Response.Headers;
        headers.XContentTypeOptions = "nosniff";
        headers.XFrameOptions = "DENY";
        headers.ContentSecurityPolicy = TaihProteccion.EsPagina(context, opciones) ? opciones.CspPaginas : opciones.CspApi;
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        headers["Cross-Origin-Opener-Policy"] = "same-origin";
        headers["Cross-Origin-Resource-Policy"] = "same-site";
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        return next(context);
    }
}

/// <summary>Rechaza con 403 el tráfico que no viene de las redes permitidas (fuera de la red del hospital).</summary>
public sealed class FiltroRed(IReadOnlyList<IPNetwork> redes)
{
    public bool HayRestriccion => redes.Count > 0;

    public bool Permite(IPAddress? ip)
    {
        if (!HayRestriccion) return true;
        var normalizada = Normalizar(ip);
        if (normalizada is null) return false;
        if (IPAddress.IsLoopback(normalizada)) return true;
        return redes.Any(red => red.Contains(normalizada));
    }

    public static IReadOnlyList<IPNetwork> ParsearRedes(IEnumerable<string> valores) =>
        valores.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v =>
            IPNetwork.TryParse(v.Trim(), out var red)
                ? red
                : throw new InvalidOperationException($"Seguridad:Proteccion:RedesPermitidas tiene una red inválida: '{v}'. Use CIDR, por ejemplo 192.168.0.0/16.")).ToArray();

    public static IPAddress? Normalizar(IPAddress? ip) =>
        ip is { IsIPv4MappedToIPv6: true } ? ip.MapToIPv4() : ip;
}

/// <summary>Lectura de <see cref="OpcionesProteccion.ProxiesConfiables"/>: IP sola (un equipo) o red CIDR.</summary>
public static class ProxiesConfiables
{
    public static IReadOnlyList<IPNetwork> Parsear(IEnumerable<string> valores)
    {
        var redes = new List<IPNetwork>();
        foreach (var valor in valores.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => v.Trim()))
        {
            IPNetwork red;
            if (IPAddress.TryParse(valor, out var ip))
                red = new IPNetwork(ip, ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);
            else if (!IPNetwork.TryParse(valor, out red))
                throw new InvalidOperationException(
                    $"Seguridad:Proteccion:ProxiesConfiables tiene un valor inválido: '{valor}'. Use una IP (10.0.0.5) o CIDR (10.0.0.0/24).");
            if (red.PrefixLength == 0)
                throw new InvalidOperationException(
                    "Seguridad:Proteccion:ProxiesConfiables no admite /0: confiaría en cualquiera y permitiría falsificar la IP.");
            redes.Add(red);
            // Kestrel puede entregar una conexión IPv4 como ::ffff:a.b.c.d; se agrega también esa forma.
            if (red.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                redes.Add(new IPNetwork(red.BaseAddress.MapToIPv6(), 96 + red.PrefixLength));
        }
        return redes;
    }
}

public sealed class FiltroRedMiddleware(RequestDelegate next, FiltroRed filtro, ILogger<FiltroRedMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (filtro.Permite(context.Connection.RemoteIpAddress))
        {
            await next(context);
            return;
        }

        logger.LogWarning("Acceso rechazado desde una red no permitida. IP {Ip}, ruta {Ruta}",
            TaihProteccion.ClaveIp(context), context.Request.Path.Value);
        await TaihProteccion.EscribirErrorAsync(context, StatusCodes.Status403Forbidden, "RED_NO_PERMITIDA",
            "Forbidden", "El acceso solo está permitido desde la red del hospital.");
    }
}
