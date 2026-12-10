using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace TAIH.Seguridad.Api.Auth.Sso;

/// <summary>PKCE (RFC 7636). Solo se acepta S256: "plain" no protege contra la intercepción del código.</summary>
public static class Pkce
{
    public const string MetodoS256 = "S256";

    /// <summary>code_challenge y code_verifier: 43 a 128 caracteres [A-Z a-z 0-9 - . _ ~].</summary>
    public static bool FormatoValido(string? valor) =>
        valor is { Length: >= 43 and <= 128 } && valor.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    public static string Calcular(string codeVerifier) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));

    public static bool Verificar(string codeVerifier, string codeChallenge) =>
        FormatoValido(codeVerifier) && CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Calcular(codeVerifier)), Encoding.ASCII.GetBytes(codeChallenge));
}

public sealed record CodigoAutorizacion(
    string ClientId,
    string RedirectUri,
    string CodeChallenge,
    Guid UsuarioId,
    Guid SesionId,
    string? Nonce,
    string Scope,
    DateTime AuthTimeUtc,
    DateTime ExpiraUtc);

/// <summary>
/// Códigos de autorización: aleatorios (256 bits), de un solo uso y válidos 60 segundos.
/// Se guarda solo el hash del código. Viven en memoria: con varias instancias de la API
/// habría que moverlos a un almacén compartido (Redis o la base).
/// </summary>
public sealed class CodigosAutorizacion(TimeProvider timeProvider)
{
    public static readonly TimeSpan Vigencia = TimeSpan.FromSeconds(60);
    private readonly ConcurrentDictionary<string, CodigoAutorizacion> _codigos = new(StringComparer.Ordinal);

    public string Emitir(Func<DateTime, CodigoAutorizacion> crear)
    {
        Limpiar();
        var codigo = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        _codigos[Clave(codigo)] = crear(Ahora.Add(Vigencia));
        return codigo;
    }

    /// <summary>Entrega el código una sola vez (TryRemove es atómico): un segundo intento siempre falla.</summary>
    public CodigoAutorizacion? Canjear(string? codigo)
    {
        if (string.IsNullOrEmpty(codigo) || codigo.Length > 100) return null;
        return _codigos.TryRemove(Clave(codigo), out var datos) && datos.ExpiraUtc > Ahora ? datos : null;
    }

    private DateTime Ahora => timeProvider.GetUtcNow().UtcDateTime;

    private static string Clave(string codigo) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(codigo)));

    private void Limpiar()
    {
        var ahora = Ahora;
        foreach (var (clave, datos) in _codigos)
            if (datos.ExpiraUtc <= ahora) _codigos.TryRemove(clave, out _);
    }
}
