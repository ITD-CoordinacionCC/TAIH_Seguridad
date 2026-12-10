using System.Security.Cryptography;
using System.Text;
using FluentValidation;
using TAIH.Seguridad.Application.Common;
using TAIH.Seguridad.Domain.Entities;

namespace TAIH.Seguridad.Application.Aplicaciones;

public interface IAplicacionClienteRepository
{
    Task<AplicacionCliente?> BuscarAsync(string clientId, CancellationToken cancellationToken);
    Task<IReadOnlyList<AplicacionCliente>> ListarActivasAsync(CancellationToken cancellationToken);
    Task<bool> ExisteAsync(string clientId, CancellationToken cancellationToken);
    Task AgregarAsync(AplicacionCliente aplicacion, CancellationToken cancellationToken);
    Task GuardarCambiosAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Secretos de cliente: 32 bytes aleatorios. Como tienen mucha entropía (no son contraseñas humanas),
/// basta un SHA-256 para guardarlos; la comparación es en tiempo constante.
/// </summary>
public static class SecretoCliente
{
    public static string Generar() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Hash(string secreto) =>
        "sha256$" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secreto)));

    public static bool Verificar(string? hashGuardado, string? secreto)
    {
        if (string.IsNullOrEmpty(hashGuardado) || string.IsNullOrEmpty(secreto)) return false;
        var esperado = Encoding.ASCII.GetBytes(hashGuardado);
        var recibido = Encoding.ASCII.GetBytes(Hash(secreto));
        return CryptographicOperations.FixedTimeEquals(esperado, recibido);
    }
}

/// <summary>Reglas para las direcciones de regreso: absolutas, http(s), sin fragmento ni comodines.</summary>
public static class UriRetorno
{
    public static bool EsValida(string? uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var u)
        && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp)
        && string.IsNullOrEmpty(u.Fragment)
        && string.IsNullOrEmpty(u.UserInfo)
        && !uri!.Contains('*');

    /// <summary>Origen (esquema://host:puerto) de una dirección, para CORS.</summary>
    public static string Origen(string uri)
    {
        var u = new Uri(uri);
        return u.IsDefaultPort ? $"{u.Scheme}://{u.Host}" : $"{u.Scheme}://{u.Host}:{u.Port}";
    }
}

public sealed record RegistrarAplicacionCommand(
    string ClientId,
    string Nombre,
    string Modulo,
    string Tipo,
    bool PermiteClientCredentials,
    bool PermiteAuthorizationCode,
    IReadOnlyList<string>? UrisRetorno,
    IReadOnlyList<string>? UrisCierreSesion,
    string? UrlInicio) : ICommand<AplicacionRegistrada>;

/// <summary>El secreto en claro solo se devuelve una vez, al registrar o rotar; SEG guarda únicamente su hash.</summary>
public sealed record AplicacionRegistrada(Guid Id, string ClientId, string? ClientSecret);

public sealed class AplicacionDuplicadaException : Exception { }

public sealed class AplicacionNoEncontradaException : Exception { }

public sealed class RegistrarAplicacionValidator : AbstractValidator<RegistrarAplicacionCommand>
{
    public RegistrarAplicacionValidator()
    {
        RuleFor(x => x.ClientId).NotEmpty().Matches("^[a-z0-9][a-z0-9-]{2,59}$")
            .WithMessage("client_id: 3 a 60 caracteres en minúsculas, números o guion (ej. expediente-web).");
        RuleFor(x => x.Nombre).NotEmpty().MaximumLength(120);
        RuleFor(x => x.Modulo).NotEmpty().MaximumLength(10).Matches("^[A-Za-z0-9]+$");
        RuleFor(x => x.Tipo).Must(t => t is AplicacionCliente.TipoConfidencial or AplicacionCliente.TipoPublica)
            .WithMessage("tipo debe ser CONFIDENCIAL o PUBLICA.");
        RuleFor(x => x).Must(x => x.PermiteClientCredentials || x.PermiteAuthorizationCode)
            .WithMessage("La aplicación debe permitir al menos client_credentials o authorization_code.");
        RuleFor(x => x).Must(x => !(x.Tipo == AplicacionCliente.TipoPublica && x.PermiteClientCredentials))
            .WithMessage("Una aplicación PUBLICA (frontend) no puede pedir tokens de servicio; use una CONFIDENCIAL.");
        RuleFor(x => x).Must(x => !x.PermiteAuthorizationCode || x.UrisRetorno is { Count: > 0 })
            .WithMessage("Para SSO (authorization_code) registre al menos una dirección de retorno.");
        RuleForEach(x => x.UrisRetorno).Must(UriRetorno.EsValida).MaximumLength(300)
            .WithMessage("Dirección de retorno inválida: absoluta, http(s), sin '#', sin '*'.");
        RuleForEach(x => x.UrisCierreSesion).Must(UriRetorno.EsValida).MaximumLength(300)
            .WithMessage("Dirección de cierre de sesión inválida: absoluta, http(s), sin '#', sin '*'.");
        RuleFor(x => x.UrlInicio).Must(u => u is null || UriRetorno.EsValida(u)).MaximumLength(300)
            .WithMessage("urlInicio debe ser una dirección absoluta http(s).");
    }
}

public sealed class RegistrarAplicacionHandler(IAplicacionClienteRepository repository, TimeProvider timeProvider)
    : ICommandHandler<RegistrarAplicacionCommand, AplicacionRegistrada>
{
    public async Task<AplicacionRegistrada> Handle(RegistrarAplicacionCommand request, CancellationToken cancellationToken)
    {
        if (await repository.ExisteAsync(request.ClientId, cancellationToken))
            throw new AplicacionDuplicadaException();

        var secreto = request.Tipo == AplicacionCliente.TipoConfidencial ? SecretoCliente.Generar() : null;
        var aplicacion = new AplicacionCliente(request.ClientId, request.Nombre, request.Modulo, request.Tipo,
            secreto is null ? null : SecretoCliente.Hash(secreto),
            request.PermiteClientCredentials, request.PermiteAuthorizationCode,
            request.UrisRetorno ?? [], request.UrisCierreSesion ?? [], request.UrlInicio,
            timeProvider.GetUtcNow().UtcDateTime);
        await repository.AgregarAsync(aplicacion, cancellationToken);
        return new AplicacionRegistrada(aplicacion.Id, aplicacion.ClientId, secreto);
    }
}

public sealed record RotarSecretoCommand(string ClientId) : ICommand<AplicacionRegistrada>;

public sealed class RotarSecretoHandler(IAplicacionClienteRepository repository, TimeProvider timeProvider)
    : ICommandHandler<RotarSecretoCommand, AplicacionRegistrada>
{
    public async Task<AplicacionRegistrada> Handle(RotarSecretoCommand request, CancellationToken cancellationToken)
    {
        var aplicacion = await repository.BuscarAsync(request.ClientId, cancellationToken)
            ?? throw new AplicacionNoEncontradaException();
        var secreto = SecretoCliente.Generar();
        aplicacion.CambiarSecreto(SecretoCliente.Hash(secreto), timeProvider.GetUtcNow().UtcDateTime);
        await repository.GuardarCambiosAsync(cancellationToken);
        return new AplicacionRegistrada(aplicacion.Id, aplicacion.ClientId, secreto);
    }
}

/// <summary>Vista pública de una aplicación (nunca incluye el secreto ni su hash).</summary>
public sealed record AplicacionResumen(
    string ClientId, string Nombre, string Modulo, string Tipo, bool PermiteClientCredentials,
    bool PermiteAuthorizationCode, IReadOnlyList<string> UrisRetorno, IReadOnlyList<string> UrisCierreSesion,
    string? UrlInicio, bool Activo)
{
    public static AplicacionResumen De(AplicacionCliente a) => new(a.ClientId, a.Nombre, a.Modulo, a.Tipo,
        a.PermiteClientCredentials, a.PermiteAuthorizationCode, a.UrisRetorno, a.UrisCierreSesion, a.UrlInicio, a.Activo);
}

public sealed record ListarAplicacionesQuery : IQuery<IReadOnlyList<AplicacionResumen>>;

/// <summary>Consulta (réplica).</summary>
public sealed class ListarAplicacionesHandler(Queries.ISeguridadLecturaRepository repository)
    : IQueryHandler<ListarAplicacionesQuery, IReadOnlyList<AplicacionResumen>>
{
    public Task<IReadOnlyList<AplicacionResumen>> Handle(ListarAplicacionesQuery request, CancellationToken cancellationToken) =>
        repository.ListarAplicacionesAsync(cancellationToken);
}
