namespace TAIH.Seguridad.Domain.Entities;

public sealed class AlertaSeguridad
{
    private AlertaSeguridad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public Guid? IncidenteId { get; private set; }
    public IncidenteSeguridad? Incidente { get; private set; }
    public string Codigo { get; private set; } = string.Empty;
    public string Origen { get; private set; } = string.Empty;
    public string Severidad { get; private set; } = string.Empty;
    public string Estado { get; private set; } = string.Empty;
    public string Descripcion { get; private set; } = string.Empty;
    public DateTime GeneradaUtc { get; private set; }
    public DateTime? AtendidaUtc { get; private set; }
}
