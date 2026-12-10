namespace TAIH.Seguridad.Application.Auth;

public sealed record LoginResult(string AccessToken, int ExpiresIn, IReadOnlyList<ModuloAcceso> Modulos, Guid UsuarioId = default);
