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
using System.Threading.RateLimiting;
using TAIH.Seguridad.Api.Auth.Sso;
using TAIH.Seguridad.Api.Controllers;
using TAIH.Seguridad.Api.Auditoria;
using TAIH.Seguridad.Application.Auditoria;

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
builder.Services.AddSingleton<JwtTokenIssuer>();
builder.Services.AddSingleton<ITokenIssuer>(provider => provider.GetRequiredService<JwtTokenIssuer>());
// SSO y tokens de servicio (OAuth 2.0 / OpenID Connect).
builder.Services.AddSingleton<CodigosAutorizacion>();
builder.Services.AddMemoryCache();
builder.Services.AddRateLimiter(limiter => limiter.AddPolicy(ConnectController.PoliticaToken, context =>
    RateLimitPartition.GetFixedWindowLimiter(context.Connection.RemoteIpAddress?.ToString() ?? "desconocida",
        _ => new FixedWindowRateLimiterOptions
        {
            // Un backend canjea códigos de muchos usuarios desde la misma IP: más holgado que el login.
            PermitLimit = builder.Configuration.GetValue("Sso:TokenPorMinutoPorIp", 60),
            Window = TimeSpan.FromMinutes(1)
        })));
builder.Services.AddHostedService<AdminBootstrapService>();
var jwtSection = builder.Configuration.GetSection(JwtOptions.SectionName);
// RS256: la llave privada firma aquí; los demás módulos validan con la pública de /.well-known/jwks.json.
var llaveFirma = LlaveFirmaJwt.Cargar(jwtSection);
builder.Services.AddSingleton(llaveFirma);

var configuredLifetimeValue = jwtSection["ExpiresInSeconds"];
if (configuredLifetimeValue is not null &&
    !int.TryParse(configuredLifetimeValue, out _))
    throw new InvalidOperationException("Jwt:ExpiresInSeconds debe ser un entero; el contrato requiere 3600.");

var jwt = new JwtOptions
{
    Issuer = jwtSection["Issuer"] ?? "hospital-seguridad",
    Audience = jwtSection["Audience"] ?? "hospital-api",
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
        // Solo la llave pública y solo RS256: un token HS256 o "none" se rechaza aunque alguien tenga otra llave.
        IssuerSigningKey = llaveFirma.Publica,
        ValidAlgorithms = [LlaveFirmaJwt.Algoritmo],
        RequireSignedTokens = true,
        RequireExpirationTime = true,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        RoleClaimType = "rol",
        NameClaimType = "sub"
    };
    options.Events = new JwtBearerEvents
    {
        // Token alterado, vencido o firmado con otra llave (CU13, CU18). Nunca se guarda el token.
        OnAuthenticationFailed = context => context.HttpContext.RequestServices.GetRequiredService<IBitacora>()
            .RegistrarAsync(new Actividad(AccionesSeguridad.TokenInvalido, ResultadosActividad.Fallo,
                Recurso: context.Request.Path.Value, TipoActor: TiposActor.Anonimo,
                Detalles: new Dictionary<string, object?> { ["motivo"] = BitacoraActividades.MotivoTokenInvalido(context.Exception) })),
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
            // Token válido sin el rol que pide el recurso (CU11, CU18).
            await context.HttpContext.RequestServices.GetRequiredService<IBitacora>().RegistrarAsync(
                BitacoraActividades.DelToken(context.Principal ?? context.HttpContext.User, AccionesSeguridad.AccesoDenegado,
                    ResultadosActividad.Denegado, $"{context.Request.Method} {context.Request.Path.Value}"));
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsJsonAsync(new ApiErrorResponse([new ApiError(
                "ACCESO_DENEGADO", "Forbidden", "El usuario no tiene acceso al recurso solicitado.", 403)]));
        }
    };
}).AddCookie(SesionCentral.Esquema, SesionCentral.Configurar);
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<BitacoraActividades>();
builder.Services.AddSingleton<IBitacora>(sp => sp.GetRequiredService<BitacoraActividades>());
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
    // Los 400 de validación y los rechazos de Kestrel (413, cuerpo incompleto) son esperados;
    // solo se registran como error los fallos reales.
    SuppressDiagnosticsCallback = context => context.Exception is FluentValidation.ValidationException or BadHttpRequestException
});
app.UseMiddleware<CorsAplicacionesMiddleware>();   // CORS de /connect/token para las apps registradas
app.UseTaihProteccion();
app.UseHttpsRedirection();
// Pantalla de login (TypeScript compilado en wwwroot/js). Mismo origen que la API: no requiere CORS.
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.MapDescubrimientoJwt();
app.MapHealthChecks("/api/health", SaludRespuesta.Opciones()).AllowAnonymous();

app.Run();
