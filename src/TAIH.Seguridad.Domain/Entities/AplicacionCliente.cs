namespace TAIH.Seguridad.Domain.Entities;

/// <summary>
/// Aplicación de un módulo registrada en SEG (cliente OAuth 2.0 / OpenID Connect).
/// <list type="bullet">
/// <item><b>Confidencial</b>: tiene backend y guarda un secreto. Puede pedir tokens de servicio
/// (client credentials) y usar el SSO desde su servidor.</item>
/// <item><b>Pública</b>: frontend en el navegador (SPA). No tiene secreto; solo SSO con PKCE.</item>
/// </list>
/// </summary>
public sealed class AplicacionCliente
{
    public const string TipoConfidencial = "CONFIDENCIAL";
    public const string TipoPublica = "PUBLICA";

    private AplicacionCliente() { }

    public AplicacionCliente(string clientId, string nombre, string modulo, string tipo, string? secretoHash,
        bool permiteClientCredentials, bool permiteAuthorizationCode,
        IEnumerable<string> urisRetorno, IEnumerable<string> urisCierreSesion, string? urlInicio, DateTime ahoraUtc)
    {
        if (tipo is not (TipoConfidencial or TipoPublica))
            throw new ArgumentException("Tipo de aplicación desconocido.", nameof(tipo));
        if (tipo == TipoPublica && (secretoHash is not null || permiteClientCredentials))
            throw new ArgumentException("Una aplicación pública no tiene secreto ni pide tokens de servicio.");
        if (tipo == TipoConfidencial && secretoHash is null)
            throw new ArgumentException("Una aplicación confidencial necesita secreto.");

        Id = Guid.NewGuid();
        ClientId = clientId;
        Nombre = nombre.Trim();
        Modulo = modulo.Trim().ToUpperInvariant();
        Tipo = tipo;
        SecretoHash = secretoHash;
        PermiteClientCredentials = permiteClientCredentials;
        PermiteAuthorizationCode = permiteAuthorizationCode;
        UrisRetorno = urisRetorno.Distinct(StringComparer.Ordinal).ToList();
        UrisCierreSesion = urisCierreSesion.Distinct(StringComparer.Ordinal).ToList();
        UrlInicio = urlInicio;
        Activo = true;
        CreadoUtc = ahoraUtc;
    }

    public Guid Id { get; private set; }
    public string ClientId { get; private set; } = string.Empty;
    public string Nombre { get; private set; } = string.Empty;
    public string Modulo { get; private set; } = string.Empty;
    public string Tipo { get; private set; } = TipoPublica;
    public string? SecretoHash { get; private set; }
    public bool PermiteClientCredentials { get; private set; }
    public bool PermiteAuthorizationCode { get; private set; }
    /// <summary>Direcciones exactas a las que SEG puede regresar el código de autorización.</summary>
    public List<string> UrisRetorno { get; private set; } = [];
    /// <summary>Direcciones exactas a las que SEG puede regresar después de cerrar sesión.</summary>
    public List<string> UrisCierreSesion { get; private set; } = [];
    /// <summary>Página de inicio del módulo; el portal de SEG la usa para el botón "Abrir".</summary>
    public string? UrlInicio { get; private set; }
    public bool Activo { get; private set; }
    public DateTime CreadoUtc { get; private set; }
    public DateTime? SecretoRotadoUtc { get; private set; }

    public bool EsConfidencial => Tipo == TipoConfidencial;

    public void CambiarSecreto(string secretoHash, DateTime ahoraUtc)
    {
        if (!EsConfidencial) throw new InvalidOperationException("Una aplicación pública no tiene secreto.");
        SecretoHash = secretoHash;
        SecretoRotadoUtc = ahoraUtc;
    }

    public void Desactivar() => Activo = false;
}
