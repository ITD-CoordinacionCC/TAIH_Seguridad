namespace TAIH.Seguridad.Domain.Entities;

public sealed class Usuario
{
    private Usuario() { }

    public Usuario(Guid personalUuid, string nombreUsuario, string passwordHash)
    {
        Id = Guid.NewGuid();
        PersonalUuid = personalUuid;
        NombreUsuario = nombreUsuario.Trim();
        PasswordHash = passwordHash;
        Activo = true;
        CreadoUtc = DateTime.UtcNow;
    }

    public Guid Id { get; private set; }
    public Guid PersonalUuid { get; private set; }
    public string NombreUsuario { get; private set; } = string.Empty;
    public string PasswordHash { get; private set; } = string.Empty;
    public bool Activo { get; private set; }
    public DateTime CreadoUtc { get; private set; }
    public ICollection<UsuarioRol> Roles { get; private set; } = new List<UsuarioRol>();
}
