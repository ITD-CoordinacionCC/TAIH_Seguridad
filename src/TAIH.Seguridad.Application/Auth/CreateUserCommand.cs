using FluentValidation;
using TAIH.Seguridad.Application.Common;

namespace TAIH.Seguridad.Application.Auth;

public sealed record RoleAssignment(string Modulo, string Codigo);
public sealed record CreateUserCommand(Guid PersonalUuid, string NombreUsuario, string Password, IReadOnlyList<RoleAssignment> Roles) : ICommand<Guid>;

public sealed class CreateUserValidator : AbstractValidator<CreateUserCommand>
{
    public CreateUserValidator()
    {
        RuleFor(x => x.PersonalUuid).NotEmpty();
        RuleFor(x => x.NombreUsuario).NotEmpty().MaximumLength(100)
            .Matches(FormatoNombreUsuario.Patron).WithMessage(FormatoNombreUsuario.Mensaje);
        RuleFor(x => x.Password).NotEmpty().MinimumLength(12).MaximumLength(256);
        RuleFor(x => x.Roles)
            .Cascade(CascadeMode.Stop)
            .NotNull().WithMessage("Debe proporcionar al menos una asignación de rol.")
            .NotEmpty().WithMessage("Debe proporcionar al menos una asignación de rol.")
            .Must(roles => roles!.All(role => role is not null))
            .WithMessage("Las asignaciones de rol no pueden ser nulas.")
            .Must(HaveUniqueAssignments)
            .WithMessage("Las asignaciones de rol no deben repetirse.");
        RuleForEach(x => x.Roles).ChildRules(role =>
        {
            role.RuleFor(x => x.Modulo).NotEmpty().MaximumLength(10);
            role.RuleFor(x => x.Codigo).NotEmpty().MaximumLength(50);
        });
    }

    private static bool HaveUniqueAssignments(IReadOnlyList<RoleAssignment> roles)
    {
        var assignments = roles.Select(role => (
            Modulo: role.Modulo?.Trim().ToUpperInvariant() ?? string.Empty,
            Codigo: role.Codigo?.Trim().ToUpperInvariant() ?? string.Empty));
        return assignments.Distinct().Count() == roles.Count;
    }
}

public interface IUserAdministrationRepository
{
    Task<Guid> CreateAsync(CreateUserCommand command, string passwordHash, CancellationToken cancellationToken);
}

public sealed class CreateUserHandler(IUserAdministrationRepository repository, IPasswordHasher passwordHasher)
    : ICommandHandler<CreateUserCommand, Guid>
{
    public Task<Guid> Handle(CreateUserCommand request, CancellationToken cancellationToken) =>
        repository.CreateAsync(request, passwordHasher.Hash(request.Password), cancellationToken);
}

public sealed class UnknownRoleException : Exception { }
public sealed class DuplicateUserException : Exception { }
