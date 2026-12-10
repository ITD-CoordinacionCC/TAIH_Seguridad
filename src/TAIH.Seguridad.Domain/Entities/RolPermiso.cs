namespace TAIH.Seguridad.Domain.Entities;

public sealed class RolPermiso
{
    private RolPermiso() { }
    public Guid RolId { get; private set; }
    public Rol Rol { get; private set; } = null!;
    public Guid PermisoId { get; private set; }
    public Permiso Permiso { get; private set; } = null!;
}
