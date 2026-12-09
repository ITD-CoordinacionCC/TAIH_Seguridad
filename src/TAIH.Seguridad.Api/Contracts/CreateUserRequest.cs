using TAIH.Seguridad.Application.Auth;

namespace TAIH.Seguridad.Api.Contracts;

public sealed record CreateUserRequest(Guid PersonalUuid, string NombreUsuario, string Password, IReadOnlyList<RoleAssignment> Roles);
