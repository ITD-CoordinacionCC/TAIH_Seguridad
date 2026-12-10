using Microsoft.AspNetCore.Diagnostics;

namespace TAIH.Seguridad.Api.Contracts;

/// <summary>
/// Respuesta única para excepciones: 400 para validación y 500 genérico para lo no controlado.
/// El detalle se registra en el log (CU12) y nunca se envía al cliente.
/// </summary>
public static class ErroresNoControlados
{
    public static async Task ManejarAsync(HttpContext context)
    {
        var exception = context.Features.Get<IExceptionHandlerFeature>()?.Error;
        context.Response.ContentType = "application/json";

        if (exception is FluentValidation.ValidationException validation)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsJsonAsync(new ApiErrorResponse(validation.Errors
                .Select(error => new ApiError("SOLICITUD_INVALIDA", "Bad Request", error.ErrorMessage, 400)).ToArray()));
            return;
        }

        context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("TAIH.Seguridad.ErroresNoControlados")
            .LogError(exception, "Error no controlado en {Metodo} {Ruta}. TraceId {TraceId}",
                context.Request.Method, context.Request.Path.Value, context.TraceIdentifier);
        context.Response.StatusCode = StatusCodes.Status500InternalServerError;
        await context.Response.WriteAsJsonAsync(new ApiErrorResponse([new ApiError("ERROR_INTERNO",
            "Internal Server Error", $"Ocurrió un error inesperado. Referencia: {context.TraceIdentifier}", 500)]));
    }
}
