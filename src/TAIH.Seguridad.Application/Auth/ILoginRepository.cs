using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Application.Auth;

public interface ILoginRepository
{
    Task<Usuario?> FindByUsernameAsync(string username, CancellationToken cancellationToken);
    Task GuardarCambiosAsync(CancellationToken cancellationToken);
}
