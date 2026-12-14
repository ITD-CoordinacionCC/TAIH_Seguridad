using System.Text.Json;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using TAIH.Seguridad.Api.Contracts;
using Xunit;

namespace TAIH.Seguridad.UnitTests;

/// <summary>Respuesta única ante excepciones: los rechazos de Kestrel no se convierten en 500.</summary>
public sealed class ErroresNoControladosTests
{
    [Fact]
    public async Task CuerpoDemasiadoGrande_Responde413_NoUn500()
    {
        var (status, error) = await ManejarAsync(new BadHttpRequestException(
            "Request body too large. The max request body size is 262144 bytes.", StatusCodes.Status413PayloadTooLarge));

        Assert.Equal(413, status);
        Assert.Equal("SOLICITUD_DEMASIADO_GRANDE", error.GetProperty("code").GetString());
        Assert.Equal(413, error.GetProperty("status").GetInt32());
    }

    [Fact]
    public async Task PeticionIlegible_ConservaSuCodigo()
    {
        var (status, error) = await ManejarAsync(new BadHttpRequestException("Unexpected end of request content."));

        Assert.Equal(400, status);
        Assert.Equal("SOLICITUD_INVALIDA", error.GetProperty("code").GetString());
    }

    [Fact]
    public async Task ErrorReal_Responde500_SinDetalleInterno()
    {
        var (status, error) = await ManejarAsync(new InvalidOperationException("cadena de conexión secreta"));

        Assert.Equal(500, status);
        Assert.Equal("ERROR_INTERNO", error.GetProperty("code").GetString());
        Assert.DoesNotContain("secreta", error.GetRawText());
    }

    private static async Task<(int Status, JsonElement Error)> ManejarAsync(Exception excepcion)
    {
        var contexto = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        contexto.Request.Method = "POST";
        contexto.Request.Path = "/api/auth/login";
        contexto.Response.Body = new MemoryStream();
        contexto.Features.Set<IExceptionHandlerFeature>(new ExceptionHandlerFeature { Error = excepcion });

        await ErroresNoControlados.ManejarAsync(contexto);

        contexto.Response.Body.Position = 0;
        using var json = await JsonDocument.ParseAsync(contexto.Response.Body);
        return (contexto.Response.StatusCode, json.RootElement.GetProperty("errors")[0].Clone());
    }
}
