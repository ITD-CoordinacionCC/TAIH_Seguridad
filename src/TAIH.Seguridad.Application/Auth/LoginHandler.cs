using MediatR;

namespace TAIH.Seguridad.Application.Auth;

public sealed class LoginHandler(
    ILoginRepository repository,
    IPasswordHasher passwordHasher,
    ITokenIssuer tokenIssuer) : IRequestHandler<LoginCommand, LoginResult>
{
    public async Task<LoginResult> Handle(LoginCommand request, CancellationToken cancellationToken)
    {
        var usuario = await repository.FindByUsernameAsync(request.NombreUsuario.Trim(), cancellationToken);
        if (usuario is null || !usuario.Activo ||
            usuario.BloqueadoHastaUtc is { } lockedUntil && lockedUntil > DateTime.UtcNow ||
            !passwordHasher.Verify(usuario, request.Password))
            throw new InvalidCredentialsException();

        var (token, expiresIn) = tokenIssuer.Issue(usuario);
        var modulos = usuario.Roles
            .Select(x => new ModuloAcceso(x.Rol.Modulo, $"{x.Rol.Modulo}_{x.Rol.Codigo}"))
            .DistinctBy(x => (x.Modulo, x.Rol))
            .OrderBy(x => x.Modulo)
            .ThenBy(x => x.Rol)
            .ToArray();

        return new LoginResult(token, expiresIn, modulos);
    }
}

public sealed class InvalidCredentialsException : Exception { }
