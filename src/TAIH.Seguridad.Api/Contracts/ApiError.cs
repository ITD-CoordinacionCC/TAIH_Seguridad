namespace TAIH.Seguridad.Api.Contracts;

public sealed record ApiError(string Code, string Title, string Detail, int Status);
public sealed record ApiErrorResponse(IReadOnlyList<ApiError> Errors);
