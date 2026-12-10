using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using TAIH.Seguridad.Domain.Entities;
using TAIH.Seguridad.Infrastructure.Auth;
using TAIH.Seguridad.Infrastructure.Persistence;
using Xunit;

namespace TAIH.Seguridad.IntegrationTests;

[CollectionDefinition("Postgres API integration", DisableParallelization = true)]
public sealed class PostgresApiCollection : ICollectionFixture<PostgresApiFixture>
{
    public const string Name = "Postgres API integration";
}

public sealed class PostgresFactAttribute : FactAttribute
{
    public PostgresFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ConnectionStrings__Seguridad_Test")))
            Skip = "Define ConnectionStrings__Seguridad_Test apuntando a una base PostgreSQL exclusiva terminada en _test.";
    }
}

public sealed class PostgresApiFixture : IAsyncLifetime
{
    private Process? _apiProcess;
    private readonly HttpClient _httpClient = new();
    private string? _connectionString;

    public HttpClient Client => _httpClient;
    public string AdminUsername { get; private set; } = string.Empty;
    public string AdminPassword { get; private set; } = string.Empty;
    public string WorkerUsername { get; private set; } = string.Empty;
    public string WorkerPassword { get; private set; } = string.Empty;
    public string OtherModuleUsername { get; private set; } = string.Empty;
    public string OtherModulePassword { get; private set; } = string.Empty;
    public string InactiveUsername { get; private set; } = string.Empty;
    public string InactivePassword { get; private set; } = string.Empty;

    public async Task InitializeAsync()
    {
        _connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Seguridad_Test");
        if (string.IsNullOrWhiteSpace(_connectionString)) return;

        var connection = new NpgsqlConnectionStringBuilder(_connectionString);
        if (string.IsNullOrWhiteSpace(connection.Database) ||
            !connection.Database.EndsWith("_test", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("La base de integración debe terminar en _test; no se ejecutará contra otra base.");

        var options = new DbContextOptionsBuilder<SeguridadDbContext>().UseNpgsql(_connectionString).Options;
        await using (var db = new SeguridadDbContext(options))
        {
            await db.Database.MigrateAsync();

            var adminRole = await GetOrCreateRoleAsync(db, "SEG", "ADMIN", "Administrador SEG");
            var urgentRole = await GetOrCreateRoleAsync(db, "URG", "MEDICO", "Médico de urgencias");
            var surgeryRole = await GetOrCreateRoleAsync(db, "QX", "CIRUJANO", "Cirujano QX");

            var suffix = Guid.NewGuid().ToString("N");
            AdminUsername = $"it_admin_{suffix}";
            AdminPassword = "Admin-Password-123!";
            WorkerUsername = $"it_worker_{suffix}";
            WorkerPassword = "Worker-Password-123!";
            OtherModuleUsername = $"it_other_{suffix}";
            OtherModulePassword = "Other-Password-123!";
            InactiveUsername = $"it_inactive_{suffix}";
            InactivePassword = "Inactive-Password-123!";

            var hasher = new PasswordHashService();
            var admin = AddUser(db, hasher, AdminUsername, AdminPassword, adminRole);
            AddUser(db, hasher, WorkerUsername, WorkerPassword, urgentRole);
            AddUser(db, hasher, OtherModuleUsername, OtherModulePassword, surgeryRole);
            var inactive = AddUser(db, hasher, InactiveUsername, InactivePassword, urgentRole);
            await db.SaveChangesAsync();
            await db.Usuarios.Where(x => x.Id == inactive.Id)
                .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.Activo, false));
        }

        await StartApiAsync();
    }

    public async Task DisposeAsync()
    {
        _httpClient.Dispose();
        if (_apiProcess is { HasExited: false })
        {
            _apiProcess.Kill(entireProcessTree: true);
            await _apiProcess.WaitForExitAsync();
        }
        _apiProcess?.Dispose();
    }

    public async Task<HttpResponseMessage> LoginAsync(string username, string password) =>
        await Client.PostAsJsonAsync("/api/auth/login", new { nombreUsuario = username, password });

    public async Task<string> GetTokenAsync(string username, string password)
    {
        using var response = await LoginAsync(username, password);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return json.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("accessToken").GetString()!;
    }

    private static async Task<Rol> GetOrCreateRoleAsync(SeguridadDbContext db, string module, string code, string name)
    {
        var role = await db.Roles.SingleOrDefaultAsync(x => x.Modulo == module && x.Codigo == code);
        if (role is not null) return role;
        role = new Rol(module, code, name);
        db.Roles.Add(role);
        await db.SaveChangesAsync();
        return role;
    }

    private static Usuario AddUser(SeguridadDbContext db, PasswordHashService hasher, string username, string password, Rol role)
    {
        var user = new Usuario(Guid.NewGuid(), username, hasher.Hash(password));
        user.Roles.Add(new UsuarioRol(user.Id, role.Id));
        db.Usuarios.Add(user);
        return user;
    }

    private async Task StartApiAsync()
    {
        var root = FindRepositoryRoot();
        using var portReservation = new TcpListener(IPAddress.Loopback, 0);
        portReservation.Start();
        var port = ((IPEndPoint)portReservation.LocalEndpoint).Port;
        portReservation.Stop();

        var startInfo = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        var configuration = Path.GetFileName(
            Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))) ?? "Debug";
        startInfo.ArgumentList.Add("run");
        startInfo.ArgumentList.Add("--configuration");
        startInfo.ArgumentList.Add(configuration);
        startInfo.ArgumentList.Add("--no-build");
        startInfo.ArgumentList.Add("--no-restore");
        startInfo.ArgumentList.Add("--no-launch-profile");
        startInfo.ArgumentList.Add("--project");
        startInfo.ArgumentList.Add(Path.Combine(root, "src", "TAIH.Seguridad.Api", "TAIH.Seguridad.Api.csproj"));
        startInfo.Environment["ASPNETCORE_ENVIRONMENT"] = "Production";
        startInfo.Environment["ASPNETCORE_URLS"] = $"http://127.0.0.1:{port}";
        startInfo.Environment["ConnectionStrings__Seguridad"] = _connectionString!;
        using (var rsa = System.Security.Cryptography.RSA.Create(3072))
            startInfo.Environment["Jwt__PrivateKey"] = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey());
        startInfo.Environment["Jwt__Issuer"] = "hospital-seguridad";
        startInfo.Environment["Jwt__Audience"] = "hospital-api";
        startInfo.Environment["Jwt__ExpiresInSeconds"] = "3600";
        // Todas las pruebas llegan desde 127.0.0.1; el límite de login real se prueba en las unitarias.
        startInfo.Environment["Seguridad__Proteccion__LoginPorMinutoPorIp"] = "1000";
        startInfo.Environment["Seguridad__Proteccion__PeticionesPorMinutoPorIp"] = "10000";
        startInfo.Environment.Remove("BootstrapAdmin__NombreUsuario");
        startInfo.Environment.Remove("BootstrapAdmin__Password");
        startInfo.Environment.Remove("BootstrapAdmin__PersonalUuid");

        _apiProcess = Process.Start(startInfo) ?? throw new InvalidOperationException("No se pudo iniciar la API para integración.");
        _ = _apiProcess.StandardOutput.ReadToEndAsync();
        _ = _apiProcess.StandardError.ReadToEndAsync();
        Client.BaseAddress = new Uri($"http://127.0.0.1:{port}");

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        while (!timeout.IsCancellationRequested)
        {
            if (_apiProcess.HasExited)
                throw new InvalidOperationException("La API terminó antes de aceptar solicitudes de integración.");
            try
            {
                using var response = await Client.GetAsync("/api/modulos/URG", timeout.Token);
                if (response.StatusCode == HttpStatusCode.Unauthorized) return;
            }
            catch (HttpRequestException) { }
            await Task.Delay(250, timeout.Token);
        }
        throw new TimeoutException("La API no estuvo lista para las pruebas de integración.");
    }

    private static string FindRepositoryRoot()
    {
        var current = new DirectoryInfo(Directory.GetCurrentDirectory());
        while (current is not null)
        {
            if (File.Exists(Path.Combine(current.FullName, "TAIH.Seguridad.slnx"))) return current.FullName;
            current = current.Parent;
        }
        throw new DirectoryNotFoundException("No se encontró TAIH.Seguridad.slnx; ejecute las pruebas desde el checkout.");
    }
}

[Collection(PostgresApiCollection.Name)]
public sealed class PostgresApiLoginTests(PostgresApiFixture fixture)
{
    [PostgresFact]
    public async Task LoginCorrecto_EmiteToken()
    {
        using var response = await fixture.LoginAsync(fixture.WorkerUsername, fixture.WorkerPassword);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("token", json.RootElement.GetProperty("data").GetProperty("type").GetString());
        Assert.Equal("Bearer", json.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("tokenType").GetString());
    }

    [PostgresFact]
    public async Task TokenRs256_SeValidaConElJwksPublicadoYSeRechazaUnoHs256()
    {
        using var login = await fixture.LoginAsync(fixture.WorkerUsername, fixture.WorkerPassword);
        using var loginJson = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
        var token = loginJson.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("accessToken").GetString()!;

        using var configuracion = JsonDocument.Parse(await fixture.Client.GetStringAsync("/.well-known/openid-configuration"));
        Assert.Equal("hospital-seguridad", configuracion.RootElement.GetProperty("issuer").GetString());
        // Anuncia el SSO que sí existe (Authorization Code + PKCE S256 y client credentials)...
        foreach (var anunciado in new[] { "authorization_endpoint", "token_endpoint", "end_session_endpoint" })
            Assert.True(configuracion.RootElement.TryGetProperty(anunciado, out _), $"El Discovery debe anunciar '{anunciado}'.");
        Assert.Equal(["S256"], configuracion.RootElement.GetProperty("code_challenge_methods_supported")
            .EnumerateArray().Select(x => x.GetString()));
        // ...y nada que no esté implementado.
        Assert.False(configuracion.RootElement.TryGetProperty("userinfo_endpoint", out _));
        var jwksUri = new Uri(configuracion.RootElement.GetProperty("jwks_uri").GetString()!);
        var jwks = new Microsoft.IdentityModel.Tokens.JsonWebKeySet(await fixture.Client.GetStringAsync(jwksUri.PathAndQuery));

        // Lo mismo que hace AddJwtBearer con o.Authority en los demás módulos: leer Discovery y descargar el JWKS.
        var metadata = await Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectConfigurationRetriever.GetAsync(
            new Uri(fixture.Client.BaseAddress!, "/.well-known/openid-configuration").ToString(),
            new Microsoft.IdentityModel.Protocols.HttpDocumentRetriever(fixture.Client) { RequireHttps = false },
            CancellationToken.None);
        Assert.Equal("hospital-seguridad", metadata.Issuer);
        Assert.NotEmpty(metadata.SigningKeys);

        var handler = new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler { MapInboundClaims = false };
        var principal = handler.ValidateToken(token, new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            ValidIssuer = "hospital-seguridad",
            ValidAudience = "hospital-api",
            IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidAlgorithms = ["RS256"]
        }, out _);
        Assert.False(string.IsNullOrEmpty(principal.FindFirst("sub")?.Value));

        // Un token HS256 (como los de antes) ya no se acepta, tenga la llave que tenga.
        var falso = handler.WriteToken(new System.IdentityModel.Tokens.Jwt.JwtSecurityToken(
            "hospital-seguridad", "hospital-api",
            [new("sub", Guid.NewGuid().ToString()), new("rol", "SEG_ADMIN"), new("modulo", "SEG")],
            DateTime.UtcNow, DateTime.UtcNow.AddMinutes(5),
            new Microsoft.IdentityModel.Tokens.SigningCredentials(
                new Microsoft.IdentityModel.Tokens.SymmetricSecurityKey(System.Security.Cryptography.RandomNumberGenerator.GetBytes(64)),
                Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha256)));
        using var peticion = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
        peticion.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", falso);
        using var respuesta = await fixture.Client.SendAsync(peticion);
        Assert.Equal(HttpStatusCode.Unauthorized, respuesta.StatusCode);
    }

    [PostgresFact]
    public async Task LoginConPasswordIncorrecta_Devuelve401()
    {
        using var response = await fixture.LoginAsync(fixture.WorkerUsername, "Wrong-Password-123!");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [PostgresFact]
    public async Task LoginCuentaInactiva_Devuelve401()
    {
        using var response = await fixture.LoginAsync(fixture.InactiveUsername, fixture.InactivePassword);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [PostgresFact]
    public async Task RecursoSinToken_Devuelve401()
    {
        using var response = await fixture.Client.GetAsync("/api/modulos/URG");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [PostgresFact]
    public async Task ModuloAjeno_Devuelve403YFiltraRolesDelModuloAutorizado()
    {
        var token = await fixture.GetTokenAsync(fixture.OtherModuleUsername, fixture.OtherModulePassword);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/modulos/URG");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        using var response = await fixture.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);

        using var allowedRequest = new HttpRequestMessage(HttpMethod.Get, "/api/modulos/QX");
        allowedRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        using var allowedResponse = await fixture.Client.SendAsync(allowedRequest);
        Assert.Equal(HttpStatusCode.OK, allowedResponse.StatusCode);
        using var json = JsonDocument.Parse(await allowedResponse.Content.ReadAsStringAsync());
        var roles = json.RootElement.GetProperty("data").GetProperty("roles").EnumerateArray().Select(x => x.GetString());
        Assert.All(roles, role => Assert.StartsWith("QX_", role));
    }

    [PostgresFact]
    public async Task EndpointAdmin_RechazaSinRolYPermiteConRol()
    {
        var workerToken = await fixture.GetTokenAsync(fixture.WorkerUsername, fixture.WorkerPassword);
        using var deniedRequest = CreateRoleRequest("SIN_ROL");
        deniedRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", workerToken);
        using var deniedResponse = await fixture.Client.SendAsync(deniedRequest);
        Assert.Equal(HttpStatusCode.Forbidden, deniedResponse.StatusCode);

        var adminToken = await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword);
        using var allowedRequest = CreateRoleRequest($"IT_{Guid.NewGuid():N}"[..12]);
        allowedRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);
        using var allowedResponse = await fixture.Client.SendAsync(allowedRequest);
        Assert.Equal(HttpStatusCode.Created, allowedResponse.StatusCode);
    }

    [PostgresFact]
    public async Task CrearUsuarioConRolExistente_PermiteLogin()
    {
        var adminToken = await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword);
        var username = $"created_{Guid.NewGuid():N}";
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/usuarios")
        {
            Content = JsonContent.Create(new
            {
                personalUuid = Guid.NewGuid(),
                nombreUsuario = username,
                password = "Created-Password-123!",
                roles = new[] { new { modulo = "URG", codigo = "MEDICO" } }
            })
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);
        using var response = await fixture.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var login = await fixture.LoginAsync(username, "Created-Password-123!");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
    }

    [PostgresFact]
    public async Task CrearUsuarioConRolInexistente_Devuelve400()
    {
        var adminToken = await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/usuarios")
        {
            Content = JsonContent.Create(new
            {
                personalUuid = Guid.NewGuid(),
                nombreUsuario = $"unknown_{Guid.NewGuid():N}",
                password = "Created-Password-123!",
                roles = new[] { new { modulo = "ZZZ", codigo = "INEXISTENTE" } }
            })
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);
        using var response = await fixture.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [PostgresFact]
    public async Task CrearUsuarioConRolesNulos_DevuelveErrorHospitalario400()
    {
        var adminToken = await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/usuarios")
        {
            Content = JsonContent.Create(new
            {
                personalUuid = Guid.NewGuid(),
                nombreUsuario = $"nullroles_{Guid.NewGuid():N}",
                password = "Created-Password-123!",
                roles = (object?)null
            })
        };
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);
        using var response = await fixture.Client.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.True(json.RootElement.TryGetProperty("errors", out var errors));
        Assert.NotEmpty(errors.EnumerateArray());
        Assert.All(errors.EnumerateArray(), error =>
        {
            Assert.True(error.TryGetProperty("code", out _));
            Assert.True(error.TryGetProperty("title", out _));
            Assert.True(error.TryGetProperty("detail", out _));
            Assert.Equal(400, error.GetProperty("status").GetInt32());
        });
    }

    private static HttpRequestMessage CreateRoleRequest(string code) => new(HttpMethod.Post, "/api/roles")
    {
        Content = JsonContent.Create(new { modulo = "ITEST", codigo = code, nombre = "Rol de integración" })
    };
}
