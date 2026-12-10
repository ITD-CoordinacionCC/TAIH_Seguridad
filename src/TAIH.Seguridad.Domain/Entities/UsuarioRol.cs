namespace TAIH.Seguridad.Domain.Entities;

public sealed class UsuarioRol
{
    private UsuarioRol() { }

    public UsuarioRol(Guid usuarioId, Guid rolId)
    {
        UsuarioId = usuarioId;
        RolId = rolId;
        AsignadoUtc = DateTime.UtcNow;
        Activo = true;
    }

    public Guid UsuarioId { get; private set; }
    public Usuario Usuario { get; private set; } = null!;
    public Guid RolId { get; private set; }
    public Rol Rol { get; private set; } = null!;
    public DateTime AsignadoUtc { get; private set; }
    public DateTime? RevocadoUtc { get; private set; }
    public bool Activo { get; private set; }
}
