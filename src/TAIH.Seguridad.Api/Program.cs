using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using TAIH.Seguridad.Application;
using TAIH.Seguridad.Infrastructure;
using TAIH.Seguridad.Infrastructure.Auth;
using TAIH.Seguridad.Api.Auth;
using TAIH.Seguridad.Application.Auth;
using TAIH.Seguridad.Api.Contracts;
using TAIH.Seguridad.Api.Salud;
using TAIH.Seguridad.SecurityLibrary;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();
builder.Services.Configure<Microsoft.AspNetCore.Mvc.ApiBehaviorOptions>(options =>
{
    options.InvalidModelStateResponseFactory = context =>
    {
        var details = context.ModelState.Values.SelectMany(value => value.Errors)
            .Select(error => string.IsNullOrWhiteSpace(error.ErrorMessage)
                ? "La solicitud tiene un formato inválido."
                : error.ErrorMessage)
            .Distinct()
            .Select(detail => new ApiError("SOLICITUD_INVALIDA", "Bad Request", detail, StatusCodes.Status400BadRequest))
            .ToArray();
        if (details.Length == 0)
            details = [new ApiError("SOLICITUD_INVALIDA", "Bad Request", "La solicitud no es válida.", 400)];
        return new Microsoft.AspNetCore.Mvc.BadRequestObjectResult(new ApiErrorResponse(details));
    };
});
builder.Services.AddApplication();
builder.Services.AddInfrastructure(builder.Configuration);
builder.Services.AddTaihProteccion(builder.Configuration);
builder.Services.AddHealthChecks()
    .AddCheck<BasePrimariaHealthCheck>("primaria")
    .AddCheck<ReplicaLecturaHealthCheck>("replica");
builder.Services.AddSingleton<ITokenIssuer, JwtTokenIssuer>();
builder.Services.AddHostedService<AdminBootstrapService>();
var jwtSection = builder.Configuration.GetSection(JwtOptions.SectionName);
var signingKeyBase64 = jwtSection["SigningKey"];
if (string.IsNullOrWhiteSpace(signingKeyBase64))
    throw new InvalidOperationException("Falta Jwt__SigningKey. Configure una llave aleatoria codificada en Base64.");

byte[] signingKey;
try
{
    signingKey = Convert.FromBase64String(signingKeyBase64);
}
catch (FormatException exception)
{
    throw new InvalidOperationException("Jwt__SigningKey debe ser una cadena Base64 válida.", exception);
}

if (signingKey.Length < 64)
    throw new InvalidOperationException("Jwt__SigningKey debe decodificarse a un mínimo de 64 bytes.");

var configuredLifetimeValue = jwtSection["ExpiresInSeconds"];
if (configuredLifetimeValue is not null &&
    !int.TryParse(configuredLifetimeValue, out _))
    throw new InvalidOperationException("Jwt:ExpiresInSeconds debe ser un entero; el contrato requiere 3600.");

var jwt = new JwtOptions
{
    Issuer = jwtSection["Issuer"] ?? "hospital-seguridad",
    Audience = jwtSection["Audience"] ?? "hospital-api",
    SigningKey = signingKey,
    ExpiresInSeconds = int.TryParse(configuredLifetimeValue, out var configuredLifetime)
        ? configuredLifetime
        : 3600
};
if (jwt.Issuer != "hospital-seguridad")
    throw new InvalidOperationException("Jwt:Issuer debe ser hospital-seguridad según el contrato hospitalario.");
if (jwt.Audience != "hospital-api")
    throw new InvalidOperationException("Jwt:Audience debe ser hospital-api según el contrato hospitalario.");
if (jwt.ExpiresInSeconds != 3600)
    throw new InvalidOperationException("Jwt:ExpiresInSeconds debe ser 3600 según el contrato hospitalario.");
builder.Services.Configure<JwtOptions>(options =>
{
    options.Issuer = jwt.Issuer;
    options.Audience = jwt.Audience;
    options.SigningKey = jwt.SigningKey;
    options.ExpiresInSeconds = jwt.ExpiresInSeconds;
});

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    options.MapInboundClaims = false;
    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = jwt.Issuer,
        ValidateAudience = true,
        ValidAudience = jwt.Audience,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(jwt.SigningKey),
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        RoleClaimType = "rol",
        NameClaimType = "sub"
    };
    options.Events = new JwtBearerEvents
    {
        OnChallenge = async context =>
        {
            context.HandleResponse();
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsJsonAsync(new ApiErrorResponse([new ApiError(
                "TOKEN_INVALIDO", "Unauthorized", "Se requiere un token válido.", 401)]));
        },
        OnForbidden = async context =>
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsJsonAsync(new ApiErrorResponse([new ApiError(
                "ACCESO_DENEGADO", "Forbidden", "El usuario no tiene acceso al recurso solicitado.", 403)]));
        }
    };
});
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<IAuthorizationHandler, ModuleAccessAuthorizationHandler>();
builder.Services.AddAuthorization(options =>
    options.AddPolicy("ModuleAccess", policy => policy.Requirements.Add(new ModuleAccessRequirement())));
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseExceptionHandler(new ExceptionHandlerOptions
{
    ExceptionHandler = ErroresNoControlados.ManejarAsync,
    // Los 400 de validación son esperados; solo se registran como error los fallos reales.
    SuppressDiagnosticsCallback = context => context.Exception is FluentValidation.ValidationException
});
app.UseTaihProteccion();
app.UseHttpsRedirection();
// Pantalla de login (TypeScript compilado en wwwroot/js). Mismo origen que la API: no requiere CORS.
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.MapHealthChecks("/api/health", SaludRespuesta.Opciones()).AllowAnonymous();

app.Run();
