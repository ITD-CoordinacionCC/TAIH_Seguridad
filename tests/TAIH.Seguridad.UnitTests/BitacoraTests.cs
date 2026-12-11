using System.Security.Claims;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Api.Auditoria;
using TAIH.Seguridad.Application.Auditoria;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.UnitTests;

public sealed class BitacoraTests
{
    [Fact]
    public void Actividad_RecortaLosCamposAlTamanoDeLaTabla()
    {
        var registro = new BitacoraActividad(DateTime.UtcNow, "USUARIO", "SEG", "LOGIN", "FALLO",
            actorExternoId: new string('x', 500), recurso: new string('r', 500));

        Assert.Equal(200, registro.ActorExternoId!.Length);
        Assert.Equal(300, registro.Recurso!.Length);
    }

    [Fact]
    public void DelToken_DistingueServicioDePersona()
    {
        var personaId = Guid.NewGuid();
        var persona = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", personaId.ToString())], "Bearer"));
        var servicio = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "almacen"), new Claim("client_id", "almacen")], "Bearer"));

        var dePersona = BitacoraActividades.DelToken(persona, AccionesSeguridad.AccesoDenegado, ResultadosActividad.Denegado, "/api/usuarios");
        var deServicio = BitacoraActividades.DelToken(servicio, AccionesSeguridad.AccesoDenegado, ResultadosActividad.Denegado, "/api/usuarios");

        Assert.Equal(TiposActor.Usuario, dePersona.TipoActor);
        Assert.Equal(personaId, dePersona.UsuarioId);
        Assert.Equal(TiposActor.Servicio, deServicio.TipoActor);
        Assert.Null(deServicio.UsuarioId);
        Assert.Equal("almacen", deServicio.ActorExternoId);
    }

    [Fact]
    public void MotivoTokenInvalido_ClasificaSinExponerElToken()
    {
        Assert.Equal("TOKEN_EXPIRADO", BitacoraActividades.MotivoTokenInvalido(new SecurityTokenExpiredException()));
        Assert.Equal("FIRMA_INVALIDA", BitacoraActividades.MotivoTokenInvalido(new SecurityTokenInvalidSignatureException()));
        Assert.Equal("TOKEN_INVALIDO", BitacoraActividades.MotivoTokenInvalido(new InvalidOperationException()));
    }

    [Fact]
    public async Task Registrar_SinBaseDisponible_NoInterrumpeLaOperacion()
    {
        // Sin DbContext registrado falla al guardar: debe quedar en el log y no lanzar la excepción.
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.168.1.20");
        var sinBase = new BitacoraActividades(new ServiceCollection().BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(),
            new HttpContextAccessor { HttpContext = http }, TimeProvider.System, NullLogger<BitacoraActividades>.Instance);

        var error = await Record.ExceptionAsync(() =>
            sinBase.RegistrarAsync(new Actividad(AccionesSeguridad.Login, ResultadosActividad.Exito)));
        Assert.Null(error);
    }

    [Theory]
    [InlineData(null, null, null, true)]
    [InlineData("LOGIN", "FALLO", "SEG", true)]
    [InlineData("login", "exito", "seg", true)]
    [InlineData("LOGIN'; DROP TABLE x;--", null, null, false)]
    [InlineData(null, "TAL_VEZ", null, false)]
    [InlineData(null, null, "SEG;", false)]
    public void Validador_AceptaFiltrosValidosYRechazaLosDemas(string? accion, string? resultado, string? modulo, bool valido)
    {
        var consulta = new ConsultarBitacoraQuery(Accion: accion, Resultado: resultado, Modulo: modulo);
        Assert.Equal(valido, new ConsultarBitacoraValidator().Validate(consulta).IsValid);
    }

    [Fact]
    public void Validador_RechazaRangoDeFechasInvertidoYPaginasGrandes()
    {
        var validador = new ConsultarBitacoraValidator();
        Assert.False(validador.Validate(new ConsultarBitacoraQuery(DesdeUtc: DateTime.UtcNow, HastaUtc: DateTime.UtcNow.AddDays(-1))).IsValid);
        Assert.False(validador.Validate(new ConsultarBitacoraQuery(TamanoPagina: 500)).IsValid);
    }
}
