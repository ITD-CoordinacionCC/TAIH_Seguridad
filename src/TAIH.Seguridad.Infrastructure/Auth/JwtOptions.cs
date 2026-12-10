namespace TAIH.Seguridad.Infrastructure.Auth;

/// <summary>Datos del contrato de tokens. La llave de firma RS256 la carga la API (LlaveFirmaJwt).</summary>
public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    public string Issuer { get; set; } = "hospital-seguridad";
    public string Audience { get; set; } = "hospital-api";
    public int ExpiresInSeconds { get; set; } = 3600;
}
