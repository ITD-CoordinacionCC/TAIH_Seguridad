namespace TAIH.Seguridad.Domain.Entities;

public sealed class HallazgoSeguridad
{
    private HallazgoSeguridad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public string Tipo { get; private set; } = string.Empty;
    public string Referencia { get; private set; } = string.Empty;
    public string Titulo { get; private set; } = string.Empty;
    public string Severidad { get; private set; } = string.Empty;
    public string Estado { get; private set; } = string.Empty;
    public DateTime DetectadoUtc { get; private set; }
    public DateTime? ResueltoUtc { get; private set; }
    public string? DetallesJson { get; private set; }
}
