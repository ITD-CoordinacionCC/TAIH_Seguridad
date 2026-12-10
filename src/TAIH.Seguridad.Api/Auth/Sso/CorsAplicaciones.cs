using Microsoft.Extensions.Caching.Memory;
using TAIH.Seguridad.Application.Aplicaciones;

namespace TAIH.Seguridad.Api.Auth.Sso;

/// <summary>
/// CORS de <c>POST /connect/token</c> sin configuración manual: se aceptan los orígenes de las
/// direcciones de retorno registradas por cada aplicación (un frontend SPA canjea su código desde
/// el navegador). No se permiten cookies ni credenciales: la petición solo lleva el formulario.
/// </summary>
public sealed class CorsAplicacionesMiddleware(RequestDelegate next, IMemoryCache cache)
{
    private const string Ruta = "/connect/token";

    public async Task InvokeAsync(HttpContext context, IAplicacionClienteRepository aplicaciones)
    {
        var origen = context.Request.Headers.Origin.ToString();
        if (!context.Request.Path.Equals(Ruta, StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(origen))
        {
            await next(context);
            return;
        }

        var permitidos = await cache.GetOrCreateAsync("taih.cors.aplicaciones", async entrada =>
        {
            entrada.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(1);
            return (await aplicaciones.ListarActivasAsync(context.RequestAborted))
                .Where(a => a.PermiteAuthorizationCode)
                .SelectMany(a => a.UrisRetorno)
                .Where(UriRetorno.EsValida)
                .Select(UriRetorno.Origen)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }) ?? [];

        if (!permitidos.Contains(origen))
        {
            await next(context);
            return;
        }

        var cabeceras = context.Response.Headers;
        cabeceras.AccessControlAllowOrigin = origen;
        cabeceras.Vary = "Origin";
        if (HttpMethods.IsOptions(context.Request.Method))
        {
            cabeceras.AccessControlAllowMethods = "POST";
            cabeceras.AccessControlAllowHeaders = "Content-Type, Authorization";
            cabeceras.AccessControlMaxAge = "600";
            context.Response.StatusCode = StatusCodes.Status204NoContent;
            return;
        }
        await next(context);
    }
}
