using FluentValidation;
using TAIH.Seguridad.Application.Common;

namespace TAIH.Seguridad.Application.Auth;

public sealed record CreateRoleCommand(string Modulo, string Codigo, string Nombre) : ICommand<Guid>;

public sealed class CreateRoleValidator : AbstractValidator<CreateRoleCommand>
{
    public CreateRoleValidator()
    {
        RuleFor(x => x.Modulo).NotEmpty().MaximumLength(10).Matches("^[A-Za-z0-9]+$");
        RuleFor(x => x.Codigo).NotEmpty().MaximumLength(50).Matches("^[A-Za-z0-9_-]+$");
        RuleFor(x => x.Nombre).NotEmpty().MaximumLength(100);
    }
}

public interface IRoleAdministrationRepository
{
    Task<Guid> CreateAsync(CreateRoleCommand command, CancellationToken cancellationToken);
}

public sealed class CreateRoleHandler(IRoleAdministrationRepository repository) : ICommandHandler<CreateRoleCommand, Guid>
{
    public Task<Guid> Handle(CreateRoleCommand request, CancellationToken cancellationToken) =>
        repository.CreateAsync(request, cancellationToken);
}

public sealed class DuplicateRoleException : Exception { }
