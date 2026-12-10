using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class LoginRepository(SeguridadDbContext dbContext) : ILoginRepository
{
    public Task<Usuario?> FindByUsernameAsync(string username, CancellationToken cancellationToken) =>
        dbContext.Usuarios.Include(x => x.Roles.Where(assignment => assignment.Activo)).ThenInclude(x => x.Rol)
            .SingleOrDefaultAsync(x => x.NombreUsuario == username, cancellationToken);

    public Task GuardarCambiosAsync(CancellationToken cancellationToken) => dbContext.SaveChangesAsync(cancellationToken);
}
