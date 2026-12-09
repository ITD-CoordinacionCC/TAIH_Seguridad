namespace TAIH.Seguridad.Infrastructure.Auth;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    public string Issuer { get; set; } = "hospital-seguridad";
    public string Audience { get; set; } = "hospital-api";
    public byte[] SigningKey { get; set; } = [];
    public int ExpiresInSeconds { get; set; } = 3600;
}
