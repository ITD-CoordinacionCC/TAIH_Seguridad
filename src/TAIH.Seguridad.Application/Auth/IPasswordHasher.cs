using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Application.Auth;

public interface IPasswordHasher
{
    string Hash(string password);
    bool Verify(Usuario usuario, string password);
}
