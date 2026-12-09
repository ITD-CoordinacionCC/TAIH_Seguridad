using FluentValidation;
using MediatR;

namespace TAIH.Seguridad.Application.Auth;

public sealed record LoginCommand(string NombreUsuario, string Password) : IRequest<LoginResult>;

public sealed class LoginValidator : AbstractValidator<LoginCommand>
{
    public LoginValidator()
    {
        RuleFor(x => x.NombreUsuario).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(256);
    }
}
