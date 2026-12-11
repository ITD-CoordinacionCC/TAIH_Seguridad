using TAIH.Seguridad.Application.Common;

namespace TAIH.Seguridad.Application.Auth;

/// <summary>
/// El login es un comando y no una consulta: actualiza el contador de intentos fallidos
/// y el bloqueo de la cuenta, así que lee y escribe en la base primaria.
/// </summary>
public sealed class LoginHandler(
    ILoginRepository repository,
    IPasswordHasher passwordHasher,
    ITokenIssuer tokenIssuer,
    TimeProvider timeProvider) : ICommandHandler<LoginCommand, LoginResult>
{
    public const int MaximoIntentosFallidos = 5;
    public static readonly TimeSpan DuracionBloqueo = TimeSpan.FromMinutes(15);

    public async Task<LoginResult> Handle(LoginCommand request, CancellationToken cancellationToken)
    {
        var ahora = timeProvider.GetUtcNow().UtcDateTime;
        var usuario = await repository.FindByUsernameAsync(request.NombreUsuario.Trim(), cancellationToken);
        if (usuario is null)
        {
            // Mismo costo que verificar un hash real: el tiempo de respuesta no revela qué cuentas existen.
            passwordHasher.Hash(request.Password);
            throw new InvalidCredentialsException(MotivoRechazoLogin.UsuarioInexistente);
        }

        if (!usuario.Activo || usuario.EstaBloqueado(ahora))
        {
            passwordHasher.Hash(request.Password);
            throw new InvalidCredentialsException(
                usuario.Activo ? MotivoRechazoLogin.CuentaBloqueada : MotivoRechazoLogin.CuentaInactiva, usuario.Id);
        }

        if (!passwordHasher.Verify(usuario, request.Password))
        {
            usuario.RegistrarIntentoFallido(MaximoIntentosFallidos, DuracionBloqueo, ahora);
            await repository.GuardarCambiosAsync(cancellationToken);
            throw new InvalidCredentialsException(MotivoRechazoLogin.ContrasenaIncorrecta, usuario.Id,
                bloqueoActivado: usuario.EstaBloqueado(ahora));
        }

        if (usuario.RegistrarAccesoExitoso(ahora))
            await repository.GuardarCambiosAsync(cancellationToken);

        var (token, expiresIn) = tokenIssuer.Issue(usuario);
        var modulos = usuario.Roles
            .Select(x => new ModuloAcceso(x.Rol.Modulo, $"{x.Rol.Modulo}_{x.Rol.Codigo}"))
            .DistinctBy(x => (x.Modulo, x.Rol))
            .OrderBy(x => x.Modulo)
            .ThenBy(x => x.Rol)
            .ToArray();

        return new LoginResult(token, expiresIn, modulos, usuario.Id);
    }
}

/// <summary>
/// Credenciales rechazadas. Al cliente siempre se le responde lo mismo; el motivo solo va a la bitácora.
/// </summary>
public sealed class InvalidCredentialsException(
    MotivoRechazoLogin motivo = MotivoRechazoLogin.ContrasenaIncorrecta,
    Guid? usuarioId = null,
    bool bloqueoActivado = false) : Exception("Las credenciales proporcionadas no son válidas.")
{
    public MotivoRechazoLogin Motivo { get; } = motivo;
    public Guid? UsuarioId { get; } = usuarioId;
    /// <summary>Este intento fallido fue el que bloqueó la cuenta.</summary>
    public bool BloqueoActivado { get; } = bloqueoActivado;
}

public enum MotivoRechazoLogin
{
    UsuarioInexistente,
    CuentaInactiva,
    CuentaBloqueada,
    ContrasenaIncorrecta
}
