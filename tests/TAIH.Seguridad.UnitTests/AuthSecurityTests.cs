using Microsoft.Extensions.Options;
using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;
using TAIH.Seguridad.Infrastructure.Persistence;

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
        var llave = LlaveFirmaJwt.Desde(System.Security.Cryptography.RSA.Create(2048));
        var options = Options.Create(new JwtOptions
        {
            Issuer = "hospital-seguridad",
            Audience = "hospital-api",
            ExpiresInSeconds = 3600
        });
        var user = CreateUserWithRoles(
            new RoleAssignment("URG", "MEDICO"),
            new RoleAssignment("QX", "CIRUJANO"));

        var (encoded, expiresIn) = new JwtTokenIssuer(options, llave).Issue(user);
        var jwt = new JwtSecurityTokenHandler().ReadJwtToken(encoded);

        Assert.Equal(3600, expiresIn);
        Assert.Equal("RS256", jwt.Header.Alg);
        Assert.Equal(llave.KeyId, jwt.Header.Kid);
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

    [Fact]
    public void SeguridadDbContext_BuildsSecurityModelWithoutConnectingToPostgres()
    {
        var options = new DbContextOptionsBuilder<SeguridadDbContext>()
            .UseNpgsql("Host=localhost;Database=hospital_seguridad_test;Username=test")
            .Options;
        using var context = new SeguridadDbContext(options);
        var model = context.Model;
        var expectedTypes = new[]
        {
            typeof(Usuario), typeof(Rol), typeof(UsuarioRol), typeof(Permiso), typeof(RolPermiso),
            typeof(SesionUsuario), typeof(BitacoraActividad), typeof(EventoSeguridad),
            typeof(IncidenteSeguridad), typeof(AlertaSeguridad), typeof(HallazgoSeguridad),
            typeof(ResultadoPruebaSeguridad)
        };

        foreach (var entityType in expectedTypes)
        {
            var entity = Assert.IsAssignableFrom<Microsoft.EntityFrameworkCore.Metadata.IEntityType>(
                model.FindEntityType(entityType));
            Assert.Equal("seguridad", entity.GetSchema());
            Assert.False(string.IsNullOrWhiteSpace(entity.GetTableName()));
            Assert.NotNull(entity.FindPrimaryKey());
        }

        var userRole = model.FindEntityType(typeof(UsuarioRol))!;
        Assert.Equal(2, userRole.FindPrimaryKey()!.Properties.Count);
        Assert.Contains(userRole.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(Usuario) &&
            foreignKey.DeleteBehavior == Microsoft.EntityFrameworkCore.DeleteBehavior.Cascade);
        Assert.Contains(userRole.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(Rol) &&
            foreignKey.DeleteBehavior == Microsoft.EntityFrameworkCore.DeleteBehavior.Restrict);

        var user = model.FindEntityType(typeof(Usuario))!;
        Assert.Contains(user.GetIndexes(), index => index.IsUnique &&
            index.Properties.Single().Name == nameof(Usuario.NombreUsuario));
        Assert.Contains(user.GetIndexes(), index => index.IsUnique &&
            index.Properties.Single().Name == nameof(Usuario.PersonalUuid));
        Assert.True(user.FindProperty(nameof(Usuario.BloqueadoHastaUtc))!.IsNullable);

        AssertUniqueIndex(model, typeof(Rol), nameof(Rol.Modulo), nameof(Rol.Codigo));
        AssertUniqueIndex(model, typeof(Permiso), nameof(Permiso.Modulo), nameof(Permiso.Codigo));
        AssertUniqueIndex(model, typeof(EventoSeguridad), nameof(EventoSeguridad.ModuloOrigen), nameof(EventoSeguridad.ReferenciaExterna));
        AssertUniqueIndex(model, typeof(IncidenteSeguridad), nameof(IncidenteSeguridad.Codigo));
        AssertUniqueIndex(model, typeof(HallazgoSeguridad), nameof(HallazgoSeguridad.Tipo), nameof(HallazgoSeguridad.Referencia));

        var rolePermission = model.FindEntityType(typeof(RolPermiso))!;
        Assert.Equal(2, rolePermission.FindPrimaryKey()!.Properties.Count);
        Assert.Equal(2, rolePermission.GetForeignKeys().Count());
        Assert.Contains(model.FindEntityType(typeof(SesionUsuario))!.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(Usuario) &&
            foreignKey.DeleteBehavior == Microsoft.EntityFrameworkCore.DeleteBehavior.Cascade);

        var audit = model.FindEntityType(typeof(BitacoraActividad))!;
        Assert.True(audit.FindProperty(nameof(BitacoraActividad.UsuarioId))!.IsNullable);
        Assert.Equal("jsonb", audit.FindProperty(nameof(BitacoraActividad.DetallesJson))!.GetColumnType());
        Assert.Contains(audit.GetForeignKeys(), foreignKey =>
            foreignKey.DeleteBehavior == Microsoft.EntityFrameworkCore.DeleteBehavior.SetNull);
        Assert.True(model.FindEntityType(typeof(AlertaSeguridad))!
            .FindProperty(nameof(AlertaSeguridad.IncidenteId))!.IsNullable);
        Assert.Contains(model.FindEntityType(typeof(AlertaSeguridad))!.GetForeignKeys(), foreignKey =>
            foreignKey.PrincipalEntityType.ClrType == typeof(IncidenteSeguridad) &&
            foreignKey.DeleteBehavior == Microsoft.EntityFrameworkCore.DeleteBehavior.SetNull);
        Assert.Equal("jsonb", model.FindEntityType(typeof(EventoSeguridad))!
            .FindProperty(nameof(EventoSeguridad.DatosJson))!.GetColumnType());
    }

    private static void AssertUniqueIndex(Microsoft.EntityFrameworkCore.Metadata.IModel model,
        Type entityType, params string[] properties)
    {
        var entity = model.FindEntityType(entityType)!;
        Assert.Contains(entity.GetIndexes(), index => index.IsUnique &&
            index.Properties.Select(property => property.Name).SequenceEqual(properties));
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
