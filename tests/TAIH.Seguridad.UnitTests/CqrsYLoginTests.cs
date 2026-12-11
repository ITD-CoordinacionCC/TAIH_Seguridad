using MediatR;
using Microsoft.EntityFrameworkCore;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Application.Common;
using TAIH.Seguridad.Application.Queries;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Persistence.Lectura;

namespace TAIH.Seguridad.UnitTests;

public sealed class CqrsTests
{
    private static readonly Type[] RepositoriosEscritura =
        [typeof(ILoginRepository), typeof(IUserAdministrationRepository), typeof(IRoleAdministrationRepository),
         typeof(TAIH.Seguridad.Application.Aplicaciones.IAplicacionClienteRepository), typeof(ISesionRepository)];

    [Fact]
    public void TodaPeticionMediatR_EsComandoOConsulta()
    {
        var peticiones = typeof(LoginCommand).Assembly.GetTypes()
            .Where(t => t is { IsClass: true, IsAbstract: false } && t.GetInterfaces().Any(EsIRequest))
            .ToArray();

        Assert.NotEmpty(peticiones);
        Assert.All(peticiones, t => Assert.True(
            Implementa(t, typeof(ICommand<>)) ^ Implementa(t, typeof(IQuery<>)),
            $"{t.Name} debe implementar ICommand<T> o IQuery<T> (solo uno)."));
    }

    [Fact]
    public void HandlersDeConsulta_NoUsanRepositoriosDeEscritura()
    {
        var handlersConsulta = typeof(LoginCommand).Assembly.GetTypes()
            .Where(t => Implementa(t, typeof(IQueryHandler<,>)))
            .ToArray();

        Assert.NotEmpty(handlersConsulta);
        foreach (var handler in handlersConsulta)
        {
            var dependencias = handler.GetConstructors().SelectMany(c => c.GetParameters()).Select(p => p.ParameterType);
            Assert.DoesNotContain(dependencias, RepositoriosEscritura.Contains);
        }
    }

    [Fact]
    public async Task ContextoDeLectura_NoRastreaYRechazaEscrituras()
    {
        var factory = new SeguridadLecturaContextFactory("Host=localhost;Database=hospital_seguridad_test;Username=test", usaReplica: true);
        await using var db = factory.Crear();

        Assert.Equal(QueryTrackingBehavior.NoTracking, db.ChangeTracker.QueryTrackingBehavior);
        db.Roles.Add(new Rol("SEG", "X", "X"));
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveChangesAsync());
        Assert.Contains("réplica", error.Message);
    }

    private static bool EsIRequest(Type i) => i.IsGenericType && i.GetGenericTypeDefinition() == typeof(IRequest<>);

    private static bool Implementa(Type t, Type genericInterface) =>
        t.GetInterfaces().Any(i => i.IsGenericType && i.GetGenericTypeDefinition() == genericInterface);
}

public sealed class LoginBloqueoTests
{
    private const string Password = "Correcta-123456";
    private readonly RelojFijo _reloj = new(new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero));
    private readonly HasherFalso _hasher = new();
    private readonly RepositorioFalso _repo = new();

    private LoginHandler Handler() => new(_repo, _hasher, new EmisorFalso(), _reloj);

    [Fact]
    public async Task CincoIntentosFallidos_BloqueanLaCuentaAunConPasswordCorrecta()
    {
        var usuario = _repo.Agregar("medico.urg", Password);

        for (var i = 0; i < LoginHandler.MaximoIntentosFallidos; i++)
            await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                Handler().Handle(new LoginCommand("medico.urg", "Incorrecta-1"), default));

        Assert.True(usuario.EstaBloqueado(_reloj.GetUtcNow().UtcDateTime));
        await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
            Handler().Handle(new LoginCommand("medico.urg", Password), default));

        _reloj.Avanzar(LoginHandler.DuracionBloqueo + TimeSpan.FromSeconds(1));
        var resultado = await Handler().Handle(new LoginCommand("medico.urg", Password), default);
        Assert.Equal("token", resultado.AccessToken);
        Assert.Null(usuario.BloqueadoHastaUtc);
    }

    [Fact]
    public async Task LoginExitoso_ReiniciaElContadorDeFallos()
    {
        var usuario = _repo.Agregar("enfermera.qx", Password);
        await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
            Handler().Handle(new LoginCommand("enfermera.qx", "Incorrecta-1"), default));
        Assert.Equal(1, usuario.IntentosFallidos);

        await Handler().Handle(new LoginCommand("enfermera.qx", Password), default);

        Assert.Equal(0, usuario.IntentosFallidos);
        Assert.Equal(2, _repo.Guardados);
    }

    [Fact]
    public async Task UsuarioInexistente_CalculaHashIgualQueUnoReal()
    {
        await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
            Handler().Handle(new LoginCommand("no.existe", Password), default));
        Assert.Equal(1, _hasher.HashesCalculados);
        Assert.Equal(0, _repo.Guardados);
    }

    [Theory]
    [InlineData("' OR 1=1 --")]
    [InlineData("admin'; DROP TABLE seguridad.usuario; --")]
    [InlineData("<script>alert(1)</script>")]
    public void ValidadorLogin_RechazaInyeccionesEnElUsuario(string nombreUsuario)
    {
        Assert.False(new LoginValidator().Validate(new LoginCommand(nombreUsuario, Password)).IsValid);
    }

    [Theory]
    [InlineData("admin.seg")]
    [InlineData("josé.núñez")]
    [InlineData("qx-cirujano_01")]
    public void ValidadorLogin_AceptaNombresLegitimos(string nombreUsuario)
    {
        Assert.True(new LoginValidator().Validate(new LoginCommand(nombreUsuario, Password)).IsValid);
    }

    [Fact]
    public async Task Rechazos_InformanElMotivoParaLaBitacora()
    {
        var usuario = _repo.Agregar("almacen.sup", Password);

        var inexistente = await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
            Handler().Handle(new LoginCommand("no.existe", Password), default));
        Assert.Equal(MotivoRechazoLogin.UsuarioInexistente, inexistente.Motivo);
        Assert.Null(inexistente.UsuarioId);

        InvalidCredentialsException? ultimo = null;
        for (var i = 0; i < LoginHandler.MaximoIntentosFallidos; i++)
        {
            ultimo = await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
                Handler().Handle(new LoginCommand("almacen.sup", "Incorrecta-1"), default));
            Assert.Equal(MotivoRechazoLogin.ContrasenaIncorrecta, ultimo.Motivo);
            Assert.Equal(usuario.Id, ultimo.UsuarioId);
            Assert.Equal(i == LoginHandler.MaximoIntentosFallidos - 1, ultimo.BloqueoActivado);
        }

        var bloqueada = await Assert.ThrowsAsync<InvalidCredentialsException>(() =>
            Handler().Handle(new LoginCommand("almacen.sup", Password), default));
        Assert.Equal(MotivoRechazoLogin.CuentaBloqueada, bloqueada.Motivo);
        Assert.False(bloqueada.BloqueoActivado);
        // El mensaje es el mismo en todos los casos: no revela qué cuentas existen.
        Assert.Equal(inexistente.Message, bloqueada.Message);
    }

    private sealed class RelojFijo(DateTimeOffset inicio) : TimeProvider
    {
        private DateTimeOffset _ahora = inicio;
        public override DateTimeOffset GetUtcNow() => _ahora;
        public void Avanzar(TimeSpan tiempo) => _ahora += tiempo;
    }

    private sealed class HasherFalso : IPasswordHasher
    {
        public int HashesCalculados { get; private set; }
        public string Hash(string password) { HashesCalculados++; return password; }
        public bool Verify(Usuario usuario, string password) => usuario.PasswordHash == password;
    }

    private sealed class EmisorFalso : ITokenIssuer
    {
        public (string Token, int ExpiresIn) Issue(Usuario usuario) => ("token", 3600);
    }

    private sealed class RepositorioFalso : ILoginRepository
    {
        private readonly Dictionary<string, Usuario> _usuarios = [];
        public int Guardados { get; private set; }

        public Usuario Agregar(string nombre, string password)
        {
            var usuario = new Usuario(Guid.NewGuid(), nombre, password);
            _usuarios[nombre] = usuario;
            return usuario;
        }

        public Task<Usuario?> FindByUsernameAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult(_usuarios.GetValueOrDefault(username));

        public Task GuardarCambiosAsync(CancellationToken cancellationToken)
        {
            Guardados++;
            return Task.CompletedTask;
        }
    }
}
