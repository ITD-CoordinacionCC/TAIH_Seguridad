namespace TAIH.Seguridad.Domain.Entities;

public sealed class SesionUsuario
{
    private SesionUsuario() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public Guid UsuarioId { get; private set; }
    public Usuario Usuario { get; private set; } = null!;
    public DateTime EmitidaUtc { get; private set; }
    public DateTime ExpiraUtc { get; private set; }
    public DateTime? RevocadaUtc { get; private set; }
    public string? DireccionIp { get; private set; }
    public string? AgenteUsuario { get; private set; }
}
