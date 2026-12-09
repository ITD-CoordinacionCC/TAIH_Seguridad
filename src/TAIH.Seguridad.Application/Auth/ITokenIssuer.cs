using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Application.Auth;

public interface ITokenIssuer
{
    (string Token, int ExpiresIn) Issue(Usuario usuario);
}
