namespace TAIH.Seguridad.Domain.Entities;

public sealed class IncidenteSeguridad
{
    private IncidenteSeguridad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public string Codigo { get; private set; } = string.Empty;
    public string Titulo { get; private set; } = string.Empty;
    public string Descripcion { get; private set; } = string.Empty;
    public string Severidad { get; private set; } = string.Empty;
    public string Estado { get; private set; } = string.Empty;
    public DateTime DetectadoUtc { get; private set; }
    public DateTime? CerradoUtc { get; private set; }
    public ICollection<AlertaSeguridad> Alertas { get; private set; } = new List<AlertaSeguridad>();
}
