using System.Text.Json;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using TAIH.Seguridad.Infrastructure.Persistence;
using TAIH.Seguridad.Infrastructure.Persistence.Lectura;

namespace TAIH.Seguridad.Api.Salud;

public sealed class BasePrimariaHealthCheck(SeguridadDbContext db) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
        await db.Database.CanConnectAsync(cancellationToken)
            ? HealthCheckResult.Healthy("Conectada.")
            : HealthCheckResult.Unhealthy("Sin conexión.");
}

/// <summary>Confirma que la réplica responde y que realmente es un standby (solo lectura).</summary>
public sealed class ReplicaLecturaHealthCheck(SeguridadLecturaContextFactory factory) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        if (!factory.UsaReplica)
            return HealthCheckResult.Degraded("Sin réplica configurada: las consultas usan la primaria.");

        await using var db = factory.Crear();
        try
        {
            var enRecuperacion = await db.Database
                .SqlQueryRaw<bool>("SELECT pg_is_in_recovery() AS \"Value\"")
                .SingleAsync(cancellationToken);
            return enRecuperacion
                ? HealthCheckResult.Healthy("Réplica en modo standby.")
                : HealthCheckResult.Degraded("La conexión de lectura apunta a un servidor que no es réplica.");
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return HealthCheckResult.Unhealthy("Sin conexión.");
        }
    }
}

public static class SaludRespuesta
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <summary>Solo estados y descripciones fijas; no expone cadenas de conexión ni excepciones.</summary>
    public static HealthCheckOptions Opciones() => new()
    {
        ResultStatusCodes =
        {
            [HealthStatus.Healthy] = StatusCodes.Status200OK,
            [HealthStatus.Degraded] = StatusCodes.Status200OK,
            [HealthStatus.Unhealthy] = StatusCodes.Status503ServiceUnavailable
        },
        ResponseWriter = (context, report) =>
        {
            context.Response.ContentType = "application/json";
            return context.Response.WriteAsync(JsonSerializer.Serialize(new
            {
                data = new
                {
                    estado = report.Status.ToString(),
                    componentes = report.Entries.ToDictionary(
                        entry => entry.Key,
                        entry => new { estado = entry.Value.Status.ToString(), detalle = entry.Value.Description })
                }
            }, Json));
        }
    };
}
