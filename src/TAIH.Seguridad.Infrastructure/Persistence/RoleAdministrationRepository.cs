using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class RoleAdministrationRepository(SeguridadDbContext dbContext) : IRoleAdministrationRepository
{
    public async Task<Guid> CreateAsync(CreateRoleCommand command, CancellationToken cancellationToken)
    {
        var module = command.Modulo.Trim().ToUpperInvariant();
        var code = command.Codigo.Trim().ToUpperInvariant();
        if (await dbContext.Roles.AnyAsync(x => x.Modulo == module && x.Codigo == code, cancellationToken))
            throw new DuplicateRoleException();

        var role = new Rol(module, code, command.Nombre);
        dbContext.Roles.Add(role);
        await dbContext.SaveChangesAsync(cancellationToken);
        return role.Id;
    }
}
