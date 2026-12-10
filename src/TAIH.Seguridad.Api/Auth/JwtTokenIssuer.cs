using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.Api.Auth;

/// <summary>
/// Emite todos los JWT de SEG con RS256 y el kid de la llave publicada en el JWKS:
/// access token de personas, access token de servicio (client credentials) e id_token del SSO.
/// </summary>
public sealed class JwtTokenIssuer(IOptions<JwtOptions> options, LlaveFirmaJwt llave) : ITokenIssuer
{
    public const string RolServicio = "SERVICIO";

    /// <summary>Access token de una persona (login y SSO). Audiencia hospital-api.</summary>
    public (string Token, int ExpiresIn) Issue(Usuario usuario)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, usuario.Id.ToString()),
            new("personalUuid", usuario.PersonalUuid.ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        foreach (var rol in usuario.Roles.Select(x => $"{x.Rol.Modulo}_{x.Rol.Codigo}").Distinct())
            claims.Add(new Claim("rol", rol));
        foreach (var modulo in usuario.Roles.Select(x => x.Rol.Modulo).Distinct())
            claims.Add(new Claim("modulo", modulo));

        return (Firmar(options.Value.Audience, claims), options.Value.ExpiresInSeconds);
    }

    /// <summary>
    /// Access token de servicio (módulo → módulo). Se valida igual que el de personas;
    /// se distingue por rol = SERVICIO, sub = client_id y la ausencia de personalUuid.
    /// </summary>
    public (string Token, int ExpiresIn) IssueServicio(AplicacionCliente aplicacion)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, aplicacion.ClientId),
            new("client_id", aplicacion.ClientId),
            new("modulo", aplicacion.Modulo),
            new("rol", RolServicio),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };
        return (Firmar(options.Value.Audience, claims), options.Value.ExpiresInSeconds);
    }

    /// <summary>id_token de OpenID Connect: le dice a la aplicación quién inició sesión. Audiencia = client_id.</summary>
    public string IssueIdToken(Usuario usuario, string clientId, string? nonce, DateTime authTimeUtc, Guid sesionId,
        string? accessToken = null)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, usuario.Id.ToString()),
            new(JwtRegisteredClaimNames.AuthTime, EpochTime.GetIntDate(authTimeUtc).ToString(), ClaimValueTypes.Integer64),
            new(JwtRegisteredClaimNames.Iat, EpochTime.GetIntDate(DateTime.UtcNow).ToString(), ClaimValueTypes.Integer64),
            new("sid", sesionId.ToString()),
            new("preferred_username", usuario.NombreUsuario),
            new("personalUuid", usuario.PersonalUuid.ToString())
        };
        if (!string.IsNullOrEmpty(nonce)) claims.Add(new Claim(JwtRegisteredClaimNames.Nonce, nonce));
        if (accessToken is not null)
        {
            // at_hash (OIDC Core 3.1.3.6): mitad izquierda del SHA-256 del access_token, en base64url.
            var hash = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(accessToken));
            claims.Add(new Claim(JwtRegisteredClaimNames.AtHash, Base64UrlEncoder.Encode(hash[..16])));
        }
        return Firmar(clientId, claims);
    }

    /// <summary>Valida un JWT emitido por SEG (firma, emisor y audiencia) sin revisar vigencia; para id_token_hint.</summary>
    public ClaimsPrincipal? LeerIdTokenHint(string idToken)
    {
        try
        {
            return new JwtSecurityTokenHandler { MapInboundClaims = false }.ValidateToken(idToken, new TokenValidationParameters
            {
                ValidIssuer = options.Value.Issuer,
                ValidateAudience = false,
                ValidateLifetime = false,
                IssuerSigningKey = llave.Publica,
                ValidAlgorithms = [LlaveFirmaJwt.Algoritmo]
            }, out _);
        }
        catch (Exception exception) when (exception is SecurityTokenException or ArgumentException)
        {
            return null;
        }
    }

    private string Firmar(string audiencia, IEnumerable<Claim> claims)
    {
        var ahora = DateTime.UtcNow;
        var token = new JwtSecurityToken(options.Value.Issuer, audiencia, claims,
            notBefore: ahora, expires: ahora.AddSeconds(options.Value.ExpiresInSeconds),
            signingCredentials: new SigningCredentials(llave.Privada, LlaveFirmaJwt.Algoritmo));
        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
