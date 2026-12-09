using Microsoft.Extensions.Options;
using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;

namespace TAIH.Seguridad.UnitTests;

public sealed class AuthSecurityTests
{
    private readonly PasswordHashService _passwordHasher = new();

    [Fact]
    public void PasswordHash_IsVerifiableAndUsesDifferentSalt()
    {
        const string password = "Correcta-Contraseña-123";
        var first = _passwordHasher.Hash(password);
        var second = _passwordHasher.Hash(password);
        var user = new Usuario(Guid.NewGuid(), "trabajador", first);

        Assert.StartsWith("pbkdf2-sha256$310000$", first);
        Assert.NotEqual(first, second);
        Assert.True(_passwordHasher.Verify(user, password));
    }

    [Fact]
    public void PasswordHash_RejectsWrongPasswordAndMalformedHashes()
    {
        var wrongPasswordUser = new Usuario(Guid.NewGuid(), "trabajador", _passwordHasher.Hash("Correcta-123456"));
        var malformedUser = new Usuario(Guid.NewGuid(), "malformado", "pbkdf2-sha256$310000$not-base64$also-not-base64");
        var wrongLengthUser = new Usuario(Guid.NewGuid(), "longitud", "pbkdf2-sha256$310000$AQ==$Ag==");

        Assert.False(_passwordHasher.Verify(wrongPasswordUser, "Incorrecta-123456"));
        Assert.False(_passwordHasher.Verify(malformedUser, "Correcta-123456"));
        Assert.False(_passwordHasher.Verify(wrongLengthUser, "Correcta-123456"));
    }

    [Fact]
    public void JwtIssuer_ContainsHumanClaimsAndAllAssignedModuleRoles()
    {
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(64);
        var options = Options.Create(new JwtOptions
        {
            Issuer = "hospital-seguridad",
            Audience = "hospital-api",
            SigningKey = key,
            ExpiresInSeconds = 3600
        });
        var user = CreateUserWithRoles(
            new RoleAssignment("URG", "MEDICO"),
            new RoleAssignment("QX", "CIRUJANO"));

        var (encoded, expiresIn) = new JwtTokenIssuer(options).Issue(user);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(encoded);

        Assert.Equal(3600, expiresIn);
        Assert.Equal("HS256", jwt.Header.Alg);
        Assert.Equal("hospital-seguridad", jwt.Issuer);
        Assert.Contains("hospital-api", jwt.Audiences);
        Assert.Equal(user.Id.ToString(), jwt.Claims.Single(x => x.Type == "sub").Value);
        Assert.Equal(user.PersonalUuid.ToString(), jwt.Claims.Single(x => x.Type == "personalUuid").Value);
        Assert.Contains(jwt.Claims, x => x.Type == "modulo" && x.Value == "URG");
        Assert.Contains(jwt.Claims, x => x.Type == "modulo" && x.Value == "QX");
        Assert.Contains(jwt.Claims, x => x.Type == "rol" && x.Value == "URG_MEDICO");
        Assert.Contains(jwt.Claims, x => x.Type == "rol" && x.Value == "QX_CIRUJANO");
    }

    [Fact]
    public void CreateUserValidator_RejectsNullEmptyAndDuplicateRoles()
    {
        var validator = new CreateUserValidator();
        var nullRoles = new CreateUserCommand(Guid.NewGuid(), "trabajador", "Password-12345", null!);
        var emptyRoles = nullRoles with { Roles = [] };
        var duplicateRoles = nullRoles with
        {
            Roles = [new RoleAssignment("URG", "MEDICO"), new RoleAssignment("urg", "medico")]
        };

        Assert.False(validator.Validate(nullRoles).IsValid);
        Assert.False(validator.Validate(emptyRoles).IsValid);
        Assert.False(validator.Validate(duplicateRoles).IsValid);
        Assert.True(validator.Validate(nullRoles with
        {
            Roles = [new RoleAssignment("URG", "MEDICO"), new RoleAssignment("QX", "CIRUJANO")]
        }).IsValid);
    }

    private Usuario CreateUserWithRoles(params RoleAssignment[] assignments)
    {
        var user = new Usuario(Guid.NewGuid(), "trabajador", "unused");
        foreach (var assignment in assignments)
        {
            var role = new Rol(assignment.Modulo, assignment.Codigo, assignment.Codigo);
            var userRole = new UsuarioRol(user.Id, Guid.NewGuid());
            typeof(UsuarioRol).GetProperty(nameof(UsuarioRol.Rol), BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(userRole, role);
            user.Roles.Add(userRole);
        }
        return user;
    }
}
