namespace TAIH.Seguridad.Domain.Entities;

/// <summary>
/// Sesión central de SEG (inicio de sesión único). La cookie del navegador solo guarda su Id;
/// SEG la revisa en cada autorización, así que revocarla corta el SSO de inmediato.
/// </summary>
public sealed class SesionUsuario
{
    private SesionUsuario() { }

    public SesionUsuario(Guid usuarioId, DateTime ahoraUtc, TimeSpan duracion, string? direccionIp, string? agenteUsuario)
    {
        Id = Guid.NewGuid();
        UsuarioId = usuarioId;
        EmitidaUtc = ahoraUtc;
        ExpiraUtc = ahoraUtc.Add(duracion);
        DireccionIp = direccionIp?.Length > 64 ? direccionIp[..64] : direccionIp;
        AgenteUsuario = agenteUsuario?.Length > 500 ? agenteUsuario[..500] : agenteUsuario;
    }

    public Guid Id { get; private set; } = Guid.NewGuid();
    public Guid UsuarioId { get; private set; }
    public Usuario Usuario { get; private set; } = null!;
    public DateTime EmitidaUtc { get; private set; }
    public DateTime ExpiraUtc { get; private set; }
    public DateTime? RevocadaUtc { get; private set; }
    public string? DireccionIp { get; private set; }
    public string? AgenteUsuario { get; private set; }

    public bool EstaVigente(DateTime ahoraUtc) => RevocadaUtc is null && ExpiraUtc > ahoraUtc;

    public void Revocar(DateTime ahoraUtc) => RevocadaUtc ??= ahoraUtc;
}
