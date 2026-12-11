using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace TAIH.Seguridad.IntegrationTests;

/// <summary>CU25, CU26, CU30 y CU31: la API registra sus propias actividades y SEG_ADMIN las consulta.</summary>
[Collection(PostgresApiCollection.Name)]
public sealed class BitacoraIntegracionTests(PostgresApiFixture fixture)
{
    [PostgresFact]
    public async Task RegistraLoginsAccesosDenegadosTokensInvalidosYAltas_YSoloSegAdminConsulta()
    {
        var desde = DateTime.UtcNow.AddSeconds(-5).ToString("O");
        var inexistente = $"no_existe_{Guid.NewGuid():N}"[..30];

        using (var r = await fixture.LoginAsync(inexistente, "Cualquier-Password-1")) Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        using (var r = await fixture.LoginAsync(fixture.WorkerUsername, "Wrong-Password-123!")) Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);

        var workerToken = await fixture.GetTokenAsync(fixture.WorkerUsername, fixture.WorkerPassword);
        var workerId = await IdDelTokenAsync(workerToken);
        using (var r = await EnviarAsync(HttpMethod.Get, "/api/bitacora", workerToken)) Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        using (var r = await EnviarAsync(HttpMethod.Get, "/api/auth/me", workerToken[..^4] + "AAAA")) Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);

        var adminToken = await fixture.GetTokenAsync(fixture.AdminUsername, fixture.AdminPassword);
        var codigo = $"BIT_{Guid.NewGuid():N}"[..12];
        using (var crear = new HttpRequestMessage(HttpMethod.Post, "/api/roles")
               {
                   Content = JsonContent.Create(new { modulo = "ITEST", codigo, nombre = "Rol de bitácora" })
               })
        {
            crear.Headers.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
            using var r = await fixture.Client.SendAsync(crear);
            Assert.Equal(HttpStatusCode.Created, r.StatusCode);
        }

        // Login con usuario inexistente: queda el nombre intentado y el motivo, nunca la contraseña.
        var fallido = Assert.Single(await ConsultarAsync(adminToken, $"actor={inexistente}&desde={desde}"));
        Assert.Equal("LOGIN", fallido.GetProperty("accion").GetString());
        Assert.Equal("FALLO", fallido.GetProperty("resultado").GetString());
        Assert.Equal("ANONIMO", fallido.GetProperty("tipoActor").GetString());
        Assert.Equal("USUARIO_INEXISTENTE", fallido.GetProperty("detalles").GetProperty("motivo").GetString());
        Assert.Equal("127.0.0.1", fallido.GetProperty("detalles").GetProperty("ip").GetString());
        Assert.DoesNotContain("Cualquier-Password-1", fallido.GetRawText());

        // Contraseña incorrecta y login correcto del mismo usuario, identificados por su id.
        var delTrabajador = await ConsultarAsync(adminToken, $"usuarioId={workerId}&accion=login&desde={desde}");
        Assert.Contains(delTrabajador, a => a.GetProperty("resultado").GetString() == "FALLO" &&
            a.GetProperty("detalles").GetProperty("motivo").GetString() == "CONTRASENA_INCORRECTA");
        Assert.Contains(delTrabajador, a => a.GetProperty("resultado").GetString() == "EXITO" &&
            a.GetProperty("nombreUsuario").GetString() == fixture.WorkerUsername);

        // Otras pruebas de la colección también generan 403 con este usuario: se busca el de esta prueba.
        var denegados = await ConsultarAsync(adminToken, $"usuarioId={workerId}&accion=ACCESO_DENEGADO&desde={desde}");
        Assert.Contains(denegados, a => a.GetProperty("recurso").GetString() == "GET /api/bitacora" &&
            a.GetProperty("resultado").GetString() == "DENEGADO");

        Assert.NotEmpty(await ConsultarAsync(adminToken, $"accion=TOKEN_INVALIDO&resultado=FALLO&desde={desde}"));

        var rolCreado = await ConsultarAsync(adminToken, $"accion=ROL_CREADO&actor={fixture.AdminUsername}&desde={desde}");
        Assert.Contains(rolCreado, a => a.GetProperty("detalles").GetProperty("rol").GetString() == $"ITEST_{codigo}".ToUpperInvariant());

        // De la más reciente a la más antigua.
        var todas = await ConsultarAsync(adminToken, $"desde={desde}&tamanoPagina=200");
        var fechas = todas.Select(a => a.GetProperty("fechaUtc").GetDateTime()).ToList();
        Assert.Equal(fechas.OrderByDescending(f => f), fechas);

        using (var r = await EnviarAsync(HttpMethod.Get, "/api/bitacora?resultado=TAL_VEZ", adminToken))
            Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
    }

    private async Task<List<JsonElement>> ConsultarAsync(string token, string filtros)
    {
        using var respuesta = await EnviarAsync(HttpMethod.Get, $"/api/bitacora?{filtros}", token);
        Assert.Equal(HttpStatusCode.OK, respuesta.StatusCode);
        using var json = JsonDocument.Parse(await respuesta.Content.ReadAsStringAsync());
        return json.RootElement.GetProperty("data").EnumerateArray().Select(e => e.Clone()).ToList();
    }

    private async Task<Guid> IdDelTokenAsync(string token)
    {
        using var respuesta = await EnviarAsync(HttpMethod.Get, "/api/auth/me", token);
        using var json = JsonDocument.Parse(await respuesta.Content.ReadAsStringAsync());
        return json.RootElement.GetProperty("data").GetProperty("id").GetGuid();
    }

    private Task<HttpResponseMessage> EnviarAsync(HttpMethod metodo, string ruta, string token)
    {
        var peticion = new HttpRequestMessage(metodo, ruta);
        peticion.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return fixture.Client.SendAsync(peticion);
    }
}
