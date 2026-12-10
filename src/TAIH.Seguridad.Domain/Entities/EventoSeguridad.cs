namespace TAIH.Seguridad.Domain.Entities;

public sealed class EventoSeguridad
{
    private EventoSeguridad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public string ModuloOrigen { get; private set; } = string.Empty;
    public string ReferenciaExterna { get; private set; } = string.Empty;
    public string Tipo { get; private set; } = string.Empty;
    public DateTime RecibidoUtc { get; private set; }
    public string EstadoProcesamiento { get; private set; } = string.Empty;
    public string? DatosJson { get; private set; }
}
