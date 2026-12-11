namespace TAIH.Seguridad.Domain.Entities;

/// <summary>
/// Una actividad registrada en la bitácora (CU25, CU30). Solo se agrega: nunca se modifica ni se borra.
/// </summary>
public sealed class BitacoraActividad
{
    private BitacoraActividad() { }

    public BitacoraActividad(DateTime fechaUtc, string tipoActor, string moduloOrigen, string accion, string resultado,
        Guid? usuarioId = null, string? actorExternoId = null, string? recurso = null, string? detallesJson = null)
    {
        FechaUtc = fechaUtc;
        TipoActor = Recortar(tipoActor, 20)!;
        ModuloOrigen = Recortar(moduloOrigen, 10)!;
        Accion = Recortar(accion, 120)!;
        Resultado = Recortar(resultado, 30)!;
        UsuarioId = usuarioId;
        ActorExternoId = Recortar(actorExternoId, 200);
        Recurso = Recortar(recurso, 300);
        DetallesJson = detallesJson;
    }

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

    private static string? Recortar(string? valor, int maximo) =>
        valor is null || valor.Length <= maximo ? valor : valor[..maximo];
}
