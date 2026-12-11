using FluentValidation;
using TAIH.Seguridad.Application.Common;
using TAIH.Seguridad.Application.Queries;

namespace TAIH.Seguridad.Application.Auditoria;

/// <summary>Consulta de la bitácora (CU26, CU31), de la más reciente a la más antigua. Se lee de la réplica.</summary>
public sealed record ConsultarBitacoraQuery(
    int NumeroPagina = 1,
    int TamanoPagina = 50,
    Guid? UsuarioId = null,
    string? Actor = null,
    string? Modulo = null,
    string? Accion = null,
    string? Resultado = null,
    DateTime? DesdeUtc = null,
    DateTime? HastaUtc = null) : IQuery<Pagina<ActividadRegistrada>>;

/// <summary>Filtros ya normalizados (mayúsculas, sin espacios) que recibe el repositorio.</summary>
public sealed record FiltroBitacora(
    Guid? UsuarioId, string? Actor, string? Modulo, string? Accion, string? Resultado, DateTime? DesdeUtc, DateTime? HastaUtc);

/// <param name="DetallesJson">JSON tal como se guardó, o null.</param>
public sealed record ActividadRegistrada(
    Guid Id,
    DateTime FechaUtc,
    string TipoActor,
    Guid? UsuarioId,
    string? NombreUsuario,
    string? ActorExternoId,
    string ModuloOrigen,
    string Accion,
    string? Recurso,
    string Resultado,
    string? DetallesJson);

public sealed class ConsultarBitacoraValidator : AbstractValidator<ConsultarBitacoraQuery>
{
    public ConsultarBitacoraValidator()
    {
        RuleFor(x => x.NumeroPagina).GreaterThanOrEqualTo(1);
        RuleFor(x => x.TamanoPagina).InclusiveBetween(1, 200);
        RuleFor(x => x.Actor).MaximumLength(200);
        RuleFor(x => x.Modulo).MaximumLength(10).Matches("^[A-Za-z0-9]+$").When(x => x.Modulo is not null);
        RuleFor(x => x.Accion).MaximumLength(120).Matches("^[A-Za-z_]+$").When(x => x.Accion is not null);
        RuleFor(x => x.Resultado)
            .Must(r => ResultadosActividad.Todos.Contains(r!.Trim().ToUpperInvariant()))
            .When(x => x.Resultado is not null)
            .WithMessage("resultado debe ser EXITO, FALLO o DENEGADO.");
        RuleFor(x => x).Must(x => x.DesdeUtc is null || x.HastaUtc is null || x.DesdeUtc <= x.HastaUtc)
            .WithMessage("desde debe ser anterior a hasta.");
    }
}

public sealed class ConsultarBitacoraHandler(ISeguridadLecturaRepository repository)
    : IQueryHandler<ConsultarBitacoraQuery, Pagina<ActividadRegistrada>>
{
    public Task<Pagina<ActividadRegistrada>> Handle(ConsultarBitacoraQuery request, CancellationToken cancellationToken) =>
        repository.ConsultarBitacoraAsync(request.NumeroPagina, request.TamanoPagina, new FiltroBitacora(
            request.UsuarioId,
            Vacio(request.Actor)?.Trim(),
            Vacio(request.Modulo)?.Trim().ToUpperInvariant(),
            Vacio(request.Accion)?.Trim().ToUpperInvariant(),
            Vacio(request.Resultado)?.Trim().ToUpperInvariant(),
            Utc(request.DesdeUtc),
            Utc(request.HastaUtc)), cancellationToken);

    private static string? Vacio(string? valor) => string.IsNullOrWhiteSpace(valor) ? null : valor;

    private static DateTime? Utc(DateTime? fecha) => fecha?.Kind switch
    {
        null => null,
        DateTimeKind.Utc => fecha,
        DateTimeKind.Local => fecha.Value.ToUniversalTime(),
        _ => DateTime.SpecifyKind(fecha!.Value, DateTimeKind.Utc)
    };
}
