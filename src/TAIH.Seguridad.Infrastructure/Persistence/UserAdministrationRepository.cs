using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Infrastructure.Persistence;

public sealed class UserAdministrationRepository(SeguridadDbContext dbContext) : IUserAdministrationRepository
{
    public async Task<Guid> CreateAsync(CreateUserCommand command, string passwordHash, CancellationToken cancellationToken)
    {
        if (await dbContext.Usuarios.AnyAsync(x => x.NombreUsuario == command.NombreUsuario.Trim() ||
            x.PersonalUuid == command.PersonalUuid, cancellationToken))
            throw new DuplicateUserException();

        var requestedRoles = command.Roles.Select(x => (Modulo: x.Modulo.Trim().ToUpperInvariant(), Codigo: x.Codigo.Trim().ToUpperInvariant())).ToHashSet();
        var roles = (await dbContext.Roles.ToListAsync(cancellationToken))
            .Where(role => requestedRoles.Contains((role.Modulo, role.Codigo)))
            .ToList();
        if (roles.Count != requestedRoles.Count) throw new UnknownRoleException();

        var usuario = new Usuario(command.PersonalUuid, command.NombreUsuario, passwordHash);
        foreach (var role in roles) usuario.Roles.Add(new UsuarioRol(usuario.Id, role.Id));
        dbContext.Usuarios.Add(usuario);
        await dbContext.SaveChangesAsync(cancellationToken);
        return usuario.Id;
    }
}
