using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace TAIH.Seguridad.Api.Auth;

/// <summary>
/// Llave de firma de los JWT (RS256).
/// La llave privada solo existe en este proceso y es la única que puede firmar.
/// La llave pública se publica en /.well-known/jwks.json para que los demás módulos validen
/// sin poder emitir tokens.
/// </summary>
public sealed class LlaveFirmaJwt
{
    public const string Algoritmo = SecurityAlgorithms.RsaSha256;
    public const int TamanoMinimoBits = 2048;

    private LlaveFirmaJwt(RSA rsa)
    {
        if (rsa.KeySize < TamanoMinimoBits)
            throw new InvalidOperationException(
                $"La llave RSA de Jwt debe ser de al menos {TamanoMinimoBits} bits (se recomienda 3072); tiene {rsa.KeySize}.");

        Publica = new RsaSecurityKey(rsa.ExportParameters(includePrivateParameters: false));
        Jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(Publica);
        // kid = huella RFC 7638 de la llave pública: cambia sola si se cambia la llave.
        KeyId = Base64UrlEncoder.Encode(Jwk.ComputeJwkThumbprint());
        Publica.KeyId = KeyId;
        Jwk.Kid = KeyId;
        Jwk.Use = "sig";
        Jwk.Alg = Algoritmo;
        Privada = new RsaSecurityKey(rsa) { KeyId = KeyId };
    }

    /// <summary>Solo para firmar. Nunca se serializa ni se publica.</summary>
    public RsaSecurityKey Privada { get; }

    /// <summary>Solo parámetros públicos (n, e): sirve para validar.</summary>
    public RsaSecurityKey Publica { get; }

    public string KeyId { get; }

    private JsonWebKey Jwk { get; }

    /// <summary>Contenido de /.well-known/jwks.json: únicamente kty, use, alg, kid, n y e.</summary>
    public object Jwks() => new
    {
        keys = new[]
        {
            new { kty = Jwk.Kty, use = Jwk.Use, alg = Jwk.Alg, kid = Jwk.Kid, n = Jwk.N, e = Jwk.E }
        }
    };

    public static LlaveFirmaJwt Desde(RSA rsa) => new(rsa);

    /// <summary>
    /// Lee la llave privada de la sección Jwt:
    /// <list type="bullet">
    /// <item><c>PrivateKeyPath</c>: ruta a un archivo PEM (recomendado; por ejemplo un secreto montado).</item>
    /// <item><c>PrivateKey</c>: el PEM completo, o el PKCS#8 en Base64 en una sola línea (cómodo en variables de entorno).</item>
    /// </list>
    /// </summary>
    public static LlaveFirmaJwt Cargar(IConfiguration jwt)
    {
        var ruta = jwt["PrivateKeyPath"];
        var valor = jwt["PrivateKey"];
        var rsa = RSA.Create();
        try
        {
            if (!string.IsNullOrWhiteSpace(ruta))
            {
                if (!File.Exists(ruta))
                    throw new InvalidOperationException($"No existe el archivo de Jwt:PrivateKeyPath: {ruta}");
                rsa.ImportFromPem(File.ReadAllText(ruta));
            }
            else if (!string.IsNullOrWhiteSpace(valor))
            {
                if (valor.Contains("-----BEGIN", StringComparison.Ordinal))
                    rsa.ImportFromPem(valor);
                else
                    ImportarDer(rsa, valor);
            }
            else
            {
                var mensaje = string.IsNullOrWhiteSpace(jwt["SigningKey"])
                    ? "Falta la llave de firma RS256. Configure Jwt__PrivateKeyPath (archivo PEM) o Jwt__PrivateKey."
                    : "Jwt__SigningKey (HS256) ya no se usa. Configure una llave RSA en Jwt__PrivateKeyPath o Jwt__PrivateKey.";
                throw new InvalidOperationException(mensaje);
            }

            return new LlaveFirmaJwt(rsa);
        }
        catch (CryptographicException exception)
        {
            rsa.Dispose();
            throw new InvalidOperationException("La llave RSA de Jwt no es válida: debe ser una llave privada PEM o PKCS#8.", exception);
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private static void ImportarDer(RSA rsa, string base64)
    {
        byte[] der;
        try
        {
            der = Convert.FromBase64String(base64.Trim());
        }
        catch (FormatException exception)
        {
            throw new InvalidOperationException("Jwt:PrivateKey debe ser un PEM o un PKCS#8 en Base64.", exception);
        }

        try
        {
            rsa.ImportPkcs8PrivateKey(der, out _);
        }
        catch (CryptographicException)
        {
            rsa.ImportRSAPrivateKey(der, out _);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }
}
