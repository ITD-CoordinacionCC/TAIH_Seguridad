using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.WebUtilities;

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

        if (exception is BadHttpRequestException solicitud)
        {
            // Rechazos de Kestrel al leer la petición (cuerpo mayor que el límite, cuerpo incompleto…).
            // Son un error del cliente, no del servidor: se responde su código (413, 400…) y se registra como advertencia.
            context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("TAIH.Seguridad.ErroresNoControlados")
                .LogWarning("Petición rechazada al leerla ({Status}) en {Metodo} {Ruta}: {Motivo}",
                    solicitud.StatusCode, context.Request.Method, context.Request.Path.Value, solicitud.Message);
            context.Response.StatusCode = solicitud.StatusCode;
            await context.Response.WriteAsJsonAsync(new ApiErrorResponse([solicitud.StatusCode == StatusCodes.Status413PayloadTooLarge
                ? new ApiError("SOLICITUD_DEMASIADO_GRANDE", "Payload Too Large", "El cuerpo de la petición excede el tamaño permitido.", 413)
                : new ApiError("SOLICITUD_INVALIDA", ReasonPhrases.GetReasonPhrase(solicitud.StatusCode),
                    "La solicitud no se pudo leer.", solicitud.StatusCode)]));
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
