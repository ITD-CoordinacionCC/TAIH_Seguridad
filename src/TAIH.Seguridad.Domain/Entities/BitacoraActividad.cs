namespace TAIH.Seguridad.Domain.Entities;

public sealed class BitacoraActividad
{
    private BitacoraActividad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public Guid? UsuarioId { get; private set; }
    public Usuario? Usuario { get; private set; }
    public string TipoActor { get; private set; } = string.Empty;
    public string? ActorExternoId { get; private set; }
    public string ModuloOrigen { get; private set; } = string.Empty;
    public string Accion { get; private set; } = string.Empty;
    public string? Recurso { get; private set; }
    public string Resultado { get; private set; } = string.Empty;
    public DateTime FechaUtc { get; private set; }
    public string? DetallesJson { get; private set; }
}
