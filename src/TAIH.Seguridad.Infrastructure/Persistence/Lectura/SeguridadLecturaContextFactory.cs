using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace TAIH.Seguridad.Infrastructure.Persistence.Lectura;

/// <summary>
/// Crea contextos de solo lectura conectados a la réplica (ConnectionStrings:SeguridadLectura).
/// Si no se configura réplica, usa la primaria y <see cref="UsaReplica"/> es false.
/// Reutiliza el mismo modelo que <see cref="SeguridadDbContext"/>, así que no hay un segundo
/// DbContext para las migraciones.
/// </summary>
public sealed class SeguridadLecturaContextFactory
{
    private readonly DbContextOptions<SeguridadDbContext> _options;

    public SeguridadLecturaContextFactory(string connectionString, bool usaReplica)
    {
        UsaReplica = usaReplica;
        _options = new DbContextOptionsBuilder<SeguridadDbContext>()
            .UseNpgsql(connectionString)
            .UseQueryTrackingBehavior(QueryTrackingBehavior.NoTracking)
            .AddInterceptors(SoloLecturaInterceptor.Instancia)
            .Options;
    }

    public bool UsaReplica { get; }

    public SeguridadDbContext Crear() => new(_options);
}

/// <summary>Impide que un handler de consulta guarde cambios por error.</summary>
public sealed class SoloLecturaInterceptor : SaveChangesInterceptor
{
    public static readonly SoloLecturaInterceptor Instancia = new();

    public override InterceptionResult<int> SavingChanges(DbContextEventData eventData, InterceptionResult<int> result) =>
        throw new InvalidOperationException("El contexto de lectura (réplica) no admite escrituras. Use un comando.");

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData,
        InterceptionResult<int> result, CancellationToken cancellationToken = default) =>
        throw new InvalidOperationException("El contexto de lectura (réplica) no admite escrituras. Use un comando.");
}
