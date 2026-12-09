using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.Api.Auth;

public sealed class JwtTokenIssuer(IOptions<JwtOptions> options) : ITokenIssuer
{
    public (string Token, int ExpiresIn) Issue(Usuario usuario)
    {
        var settings = options.Value;
        var expires = DateTime.UtcNow.AddSeconds(settings.ExpiresInSeconds);
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, usuario.Id.ToString()),
            new("personalUuid", usuario.PersonalUuid.ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        foreach (var assignment in usuario.Roles)
        {
            claims.Add(new Claim("rol", $"{assignment.Rol.Modulo}_{assignment.Rol.Codigo}"));
            claims.Add(new Claim("modulo", assignment.Rol.Modulo));
        }

        var key = new SymmetricSecurityKey(settings.SigningKey);
        var token = new JwtSecurityToken(settings.Issuer, settings.Audience, claims,
            notBefore: DateTime.UtcNow, expires: expires,
            signingCredentials: new SigningCredentials(key, SecurityAlgorithms.HmacSha256));
        return (new JwtSecurityTokenHandler().WriteToken(token), settings.ExpiresInSeconds);
    }
}
