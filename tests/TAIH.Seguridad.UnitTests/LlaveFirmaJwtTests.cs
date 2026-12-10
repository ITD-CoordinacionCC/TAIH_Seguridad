using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.UnitTests;

public sealed class LlaveFirmaJwtTests
{
    private static readonly LlaveFirmaJwt Llave = LlaveFirmaJwt.Desde(RSA.Create(2048));

    [Fact]
    public void Jwks_PublicaSoloLaLlavePublica()
    {
        var json = JsonSerializer.Serialize(Llave.Jwks());
        using var doc = JsonDocument.Parse(json);
        var jwk = Assert.Single(doc.RootElement.GetProperty("keys").EnumerateArray());

        Assert.Equal("RSA", jwk.GetProperty("kty").GetString());
        Assert.Equal("sig", jwk.GetProperty("use").GetString());
        Assert.Equal("RS256", jwk.GetProperty("alg").GetString());
        Assert.Equal(Llave.KeyId, jwk.GetProperty("kid").GetString());
        // Ningún parámetro privado de RSA puede salir en el JWKS.
        foreach (var privado in new[] { "d", "p", "q", "dp", "dq", "qi" })
            Assert.False(jwk.TryGetProperty(privado, out _), $"El JWKS no debe incluir '{privado}'.");
    }

    [Fact]
    public void OtroModulo_ValidaElTokenSoloConElJwksPublicado()
    {
        var token = Emitir(Llave);
        var jwks = new JsonWebKeySet(JsonSerializer.Serialize(Llave.Jwks()));

        var principal = new JwtSecurityTokenHandler { MapInboundClaims = false }
            .ValidateToken(token, ParametrosDeOtroModulo(jwks.GetSigningKeys()), out _);

        Assert.Contains(principal.Claims, c => c.Type == "rol" && c.Value == "EXP_MEDICO");
    }

    [Fact]
    public void TokenFirmadoConOtraLlave_SeRechaza()
    {
        var token = Emitir(LlaveFirmaJwt.Desde(RSA.Create(2048)));
        var jwks = new JsonWebKeySet(JsonSerializer.Serialize(Llave.Jwks()));

        Assert.ThrowsAny<SecurityTokenException>(() => new JwtSecurityTokenHandler()
            .ValidateToken(token, ParametrosDeOtroModulo(jwks.GetSigningKeys()), out _));
    }

    [Fact]
    public void TokenHs256_SeRechazaAunqueUseLaLlavePublicaComoSecreto()
    {
        // Ataque de confusión de algoritmo: firmar HS256 usando los bytes públicos como secreto.
        var secreto = new SymmetricSecurityKey(Llave.Publica.Rsa?.ExportSubjectPublicKeyInfo()
            ?? RSA.Create(Llave.Publica.Parameters).ExportSubjectPublicKeyInfo());
        var falso = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(
            "hospital-seguridad", "hospital-api", [new("sub", Guid.NewGuid().ToString()), new("rol", "SEG_ADMIN")],
            DateTime.UtcNow, DateTime.UtcNow.AddMinutes(5), new SigningCredentials(secreto, SecurityAlgorithms.HmacSha256)));

        Assert.ThrowsAny<SecurityTokenException>(() => new JwtSecurityTokenHandler()
            .ValidateToken(falso, ParametrosDeOtroModulo([Llave.Publica]), out _));
    }

    [Fact]
    public void Cargar_AceptaPemYBase64YRechazaConfiguracionInvalida()
    {
        using var rsa = RSA.Create(2048);
        var pem = Cargar(new() { ["PrivateKey"] = rsa.ExportPkcs8PrivateKeyPem() });
        var der = Cargar(new() { ["PrivateKey"] = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()) });
        Assert.Equal(pem.KeyId, der.KeyId);

        var sinLlave = Assert.Throws<InvalidOperationException>(() => Cargar(new()));
        Assert.Contains("Jwt__PrivateKeyPath", sinLlave.Message);
        var hs256 = Assert.Throws<InvalidOperationException>(() => Cargar(new() { ["SigningKey"] = "AAAA" }));
        Assert.Contains("ya no se usa", hs256.Message);
        Assert.Throws<InvalidOperationException>(() => Cargar(new() { ["PrivateKey"] = "no-es-una-llave" }));
        using var chica = RSA.Create(1024);
        Assert.Throws<InvalidOperationException>(() => LlaveFirmaJwt.Desde(chica));
    }

    private static LlaveFirmaJwt Cargar(Dictionary<string, string?> valores) =>
        LlaveFirmaJwt.Cargar(new ConfigurationBuilder().AddInMemoryCollection(valores).Build());

    private static string Emitir(LlaveFirmaJwt llave)
    {
        var usuario = new Usuario(Guid.NewGuid(), "medico.prueba", "hash");
        var asignacion = new UsuarioRol(usuario.Id, Guid.NewGuid());
        typeof(UsuarioRol).GetProperty(nameof(UsuarioRol.Rol))!.SetValue(asignacion, new Rol("EXP", "MEDICO", "Médico"));
        usuario.Roles.Add(asignacion);
        var opciones = Options.Create(new JwtOptions());
        return new JwtTokenIssuer(opciones, llave).Issue(usuario).Token;
    }

    /// <summary>Lo que configura cualquier módulo: emisor, audiencia, llaves del JWKS y solo RS256.</summary>
    private static TokenValidationParameters ParametrosDeOtroModulo(IEnumerable<SecurityKey> llaves) => new()
    {
        ValidIssuer = "hospital-seguridad",
        ValidAudience = "hospital-api",
        IssuerSigningKeys = llaves,
        ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
        RoleClaimType = "rol"
    };
}
