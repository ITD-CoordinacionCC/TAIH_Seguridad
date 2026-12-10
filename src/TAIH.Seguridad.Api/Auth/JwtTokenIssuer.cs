using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.Api.Auth;

/// <summary>Emite los JWT firmados con RS256. El encabezado lleva el kid de la llave publicada en el JWKS.</summary>
public sealed class JwtTokenIssuer(IOptions<JwtOptions> options, LlaveFirmaJwt llave) : ITokenIssuer
{
    public (string Token, int ExpiresIn) Issue(Usuario usuario)
    {
        var settings = options.Value;
        var ahora = DateTime.UtcNow;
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

        var token = new JwtSecurityToken(settings.Issuer, settings.Audience, claims,
            notBefore: ahora, expires: ahora.AddSeconds(settings.ExpiresInSeconds),
            signingCredentials: new SigningCredentials(llave.Privada, LlaveFirmaJwt.Algoritmo));
        return (new JwtSecurityTokenHandler().WriteToken(token), settings.ExpiresInSeconds);
    }
}
