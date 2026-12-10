namespace TAIH.Seguridad.Domain.Entities;

public sealed class Permiso
{
    private Permiso() { }

    public Guid Id { get; private set; } = Guid.NewGuid();
    public string Modulo { get; private set; } = string.Empty;
    public string Codigo { get; private set; } = string.Empty;
    public string Nombre { get; private set; } = string.Empty;
    public string? Descripcion { get; private set; }
    public ICollection<RolPermiso> Roles { get; private set; } = new List<RolPermiso>();
}
