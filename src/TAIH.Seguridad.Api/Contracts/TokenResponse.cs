using TAIH.Seguridad.Application.Auth;

namespace TAIH.Seguridad.Api.Contracts;

public sealed record TokenResponse(TokenData Data);
public sealed record TokenData(string Type, TokenAttributes Attributes);
public sealed record TokenAttributes(string AccessToken, string TokenType, int ExpiresIn, IReadOnlyList<ModuloAcceso> Modulos);
