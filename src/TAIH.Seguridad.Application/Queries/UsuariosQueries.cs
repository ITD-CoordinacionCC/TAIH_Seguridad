using FluentValidation;
using TAIH.Seguridad.Application.Common;

namespace TAIH.Seguridad.Application.Queries;

public sealed record ListarUsuariosQuery(int NumeroPagina = 1, int TamanoPagina = 20, string? Modulo = null)
    : IQuery<Pagina<UsuarioResumen>>;

public sealed class ListarUsuariosValidator : AbstractValidator<ListarUsuariosQuery>
{
    public ListarUsuariosValidator()
    {
        RuleFor(x => x.NumeroPagina).GreaterThanOrEqualTo(1);
        RuleFor(x => x.TamanoPagina).InclusiveBetween(1, 100);
        RuleFor(x => x.Modulo).MaximumLength(10).Matches("^[A-Za-z0-9]+$").When(x => x.Modulo is not null);
    }
}

public sealed class ListarUsuariosHandler(ISeguridadLecturaRepository repository)
    : IQueryHandler<ListarUsuariosQuery, Pagina<UsuarioResumen>>
{
    public Task<Pagina<UsuarioResumen>> Handle(ListarUsuariosQuery request, CancellationToken cancellationToken) =>
        repository.ListarUsuariosAsync(request.NumeroPagina, request.TamanoPagina,
            request.Modulo?.Trim().ToUpperInvariant(), cancellationToken);
}

/// <summary>También atiende GET /api/auth/me con el id del token.</summary>
public sealed record ObtenerUsuarioQuery(Guid Id) : IQuery<UsuarioResumen?>;

public sealed class ObtenerUsuarioValidator : AbstractValidator<ObtenerUsuarioQuery>
{
    public ObtenerUsuarioValidator() => RuleFor(x => x.Id).NotEmpty();
}

public sealed class ObtenerUsuarioHandler(ISeguridadLecturaRepository repository)
    : IQueryHandler<ObtenerUsuarioQuery, UsuarioResumen?>
{
    public Task<UsuarioResumen?> Handle(ObtenerUsuarioQuery request, CancellationToken cancellationToken) =>
        repository.ObtenerUsuarioAsync(request.Id, cancellationToken);
}

public sealed record ListarRolesQuery(string? Modulo = null) : IQuery<IReadOnlyList<RolResumen>>;

public sealed class ListarRolesValidator : AbstractValidator<ListarRolesQuery>
{
    public ListarRolesValidator() =>
        RuleFor(x => x.Modulo).MaximumLength(10).Matches("^[A-Za-z0-9]+$").When(x => x.Modulo is not null);
}

public sealed class ListarRolesHandler(ISeguridadLecturaRepository repository)
    : IQueryHandler<ListarRolesQuery, IReadOnlyList<RolResumen>>
{
    public Task<IReadOnlyList<RolResumen>> Handle(ListarRolesQuery request, CancellationToken cancellationToken) =>
        repository.ListarRolesAsync(request.Modulo?.Trim().ToUpperInvariant(), cancellationToken);
}
