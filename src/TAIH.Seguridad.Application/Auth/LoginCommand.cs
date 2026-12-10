using FluentValidation;
using TAIH.Seguridad.Application.Common;

namespace TAIH.Seguridad.Application.Auth;

public sealed record LoginCommand(string NombreUsuario, string Password) : ICommand<LoginResult>;

public sealed class LoginValidator : AbstractValidator<LoginCommand>
{
    public LoginValidator()
    {
        RuleFor(x => x.NombreUsuario).NotEmpty().MaximumLength(100)
            .Matches(FormatoNombreUsuario.Patron).WithMessage(FormatoNombreUsuario.Mensaje);
        RuleFor(x => x.Password).NotEmpty().MaximumLength(256);
    }
}

/// <summary>
/// Lista blanca de caracteres para nombres de usuario. El SQL ya va parametrizado por EF Core;
/// esto rechaza antes de llegar a la base cargas como <c>' OR 1=1 --</c> o <c>&lt;script&gt;</c>.
/// </summary>
public static class FormatoNombreUsuario
{
    public const string Patron = @"^\s*[\p{L}\p{N}._@-]+\s*$";
    public const string Mensaje = "El nombre de usuario solo admite letras, números y los caracteres . _ @ -";
}
