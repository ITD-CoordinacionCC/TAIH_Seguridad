namespace TAIH.Seguridad.Domain.Entities;

public sealed class ResultadoPruebaSeguridad
{
    private ResultadoPruebaSeguridad() { }
    public Guid Id { get; private set; } = Guid.NewGuid();
    public string IdentificadorPrueba { get; private set; } = string.Empty;
    public string Tipo { get; private set; } = string.Empty;
    public string Resultado { get; private set; } = string.Empty;
    public DateTime EjecutadaUtc { get; private set; }
    public string? DetallesJson { get; private set; }
}
