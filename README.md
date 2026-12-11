# TAIH.Seguridad

API ASP.NET Core del módulo de Seguridad Informática. El login humano es `POST /api/auth/login`; el proyecto solo incluye interfaz web de login no realiza redirecciones de navegador. La API devuelve el token y los módulos/roles permitidos.

## Proyectos

- `src/TAIH.Seguridad.Domain`: entidades.
- `src/TAIH.Seguridad.Application`: casos de uso CQRS, validadores e interfaces.
- `src/TAIH.Seguridad.Infrastructure`: PostgreSQL, EF Core, repositorios y migraciones.
- `src/TAIH.Seguridad.Api`: endpoints, autenticación JWT y Bootstrap Admin.
- `src/TAIH.Seguridad.SecurityLibrary`: protecciones HTTP reutilizables por cualquier módulo (límite de peticiones, cabeceras, filtro de red, CORS).
- `src/TAIH.Seguridad.WebJobs`: worker.
- `tests/TAIH.Seguridad.UnitTests`: pruebas unitarias y validación del modelo EF sin conexión.
- `tests/TAIH.Seguridad.IntegrationTests`: pruebas PostgreSQL aisladas a base `_test`.

## Tokens JWT (RS256) para los demás módulos

Seguridad firma los tokens con **RS256**. La llave privada solo existe en esta API y es la única que puede firmar. Los demás módulos validan con la llave pública, que se publica en:

- `GET /.well-known/jwks.json`: llave pública (`kty`, `use`, `alg`, `kid`, `n`, `e`).
- `GET /.well-known/openid-configuration`: emisor y dirección del JWKS.

Contrato del token: `iss = hospital-seguridad`, `aud = hospital-api`, `alg = RS256`, 3600 s; claims `sub` (UUID del usuario), `personalUuid`, `rol` (`MODULO_CODIGO`), `modulo` y `jti`.

Configuración en un módulo .NET (no necesita ningún secreto de Seguridad):

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.Authority = "http://{host-seguridad}";       // descarga y refresca el JWKS solo
    o.Audience = "hospital-api";
    o.RequireHttpsMetadata = false;                // solo en desarrollo
    o.MapInboundClaims = false;
    o.TokenValidationParameters.ValidIssuer = "hospital-seguridad";
    o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
    o.TokenValidationParameters.RoleClaimType = "rol";
});
```

### Llave privada

La API la lee de `Jwt__PrivateKeyPath` (archivo PEM, recomendado) o de `Jwt__PrivateKey` (PEM o PKCS#8 en Base64). Mínimo 2048 bits; se recomienda 3072. `Jwt__SigningKey` (HS256) ya no se acepta.

- **Local:** `scripts\ejecutar-api-local.ps1` crea una sola vez `secretos\jwt-dev-privada.pem` y la reutiliza.
- **Docker:** genere `secretos/jwt-privada.pem`; `docker-compose.yml` la monta como secreto en `/run/secrets/jwt_privada`.

```powershell
New-Item -ItemType Directory -Force secretos | Out-Null
$rsa = [Security.Cryptography.RSA]::Create(3072); Set-Content secretos\jwt-privada.pem $rsa.ExportPkcs8PrivateKeyPem() -Encoding ascii -NoNewline; $rsa.Dispose()
```

`secretos/` y `*.pem` están en `.gitignore` y `.dockerignore`. Use una llave distinta en desarrollo y en producción. Para cambiarla, reemplace el archivo y reinicie la API: el `kid` cambia, el JWKS publica la nueva llave y los tokens anteriores dejan de valer (duran 60 minutos como máximo).

Si la API está detrás de un proxy, configure `Jwt__UrlPublica` con su dirección pública para que `jwks_uri` sea correcta.

## SSO y tokens de servicio (OpenID Connect)

SEG es el proveedor de identidad del hospital. El contrato completo para los módulos está en [docs/INTEGRACION_SEGURIDAD.md](docs/INTEGRACION_SEGURIDAD.md) (secciones 5 y 11).

| Endpoint | Para qué |
|---|---|
| `GET /connect/authorize` | SSO: Authorization Code + PKCE (solo `S256`). Sin sesión, manda a la pantalla de login de SEG |
| `POST /connect/token` | Canje del código (`authorization_code`) y tokens de servicio (`client_credentials`) |
| `GET /connect/logout` | Cierra la sesión central y regresa solo a URIs de cierre registradas |
| `POST /api/auth/sesion` / `POST /api/auth/cerrar-sesion` | Login de la pantalla de SEG con sesión central (cookie `taih_seg_sesion`, HttpOnly, SameSite=Lax, 8 h) |
| `GET /api/portal/aplicaciones` | Botones "Abrir" del portal: aplicaciones de los módulos donde el usuario tiene rol |
| `GET/POST /api/aplicaciones`, `POST /api/aplicaciones/{clientId}/secreto` | Registro de aplicaciones y rotación de secretos (`SEG_ADMIN`) |

- La sesión central se guarda en la tabla `sesion_usuario`; la cookie solo lleva su Id y se revisa contra la base en cada uso (se puede revocar).
- `redirect_uri` y `post_logout_redirect_uri` deben coincidir **exactamente** con lo registrado; si no, SEG no redirige.
- Los secretos de cliente se guardan como hash SHA-256 (son aleatorios de 256 bits) y se muestran una sola vez.
- Los códigos de autorización viven **en memoria** (60 s, un solo uso). Con varias instancias de la API habría que moverlos a un almacén compartido.
- CORS de `/connect/token` se calcula solo a partir de los orígenes de las URIs de retorno registradas.

Registrar la aplicación de un módulo (el secreto queda en `secretos\cliente-<client_id>.txt` para entregarlo por enlace de un solo uso):

```powershell
.\scripts\registrar-aplicacion.ps1 -ClientId far-backend -Nombre "Farmacia" -Modulo FAR -Sso -Servicio -UrisRetorno http://192.168.1.80:5000/signin-oidc -UrisCierreSesion http://192.168.1.80:5000/signout-callback-oidc -UrlInicio http://192.168.1.80:5000/
```

## Bitácora de actividades (CU25, CU26, CU30, CU31)

La API registra lo que pasa por Seguridad en `seguridad.bitacora_actividad`. Los registros solo se agregan: nunca se modifican ni se borran.

- Se guardan en la base primaria con un DbContext propio.
- Si el registro falla, queda en el log y la operación sigue.
- Cada registro lleva la IP en `detalles`.
- **Nunca** se guardan contraseñas, secretos ni tokens.

| Acción | Resultado | Cuándo |
|---|---|---|
| `LOGIN` | `EXITO` / `FALLO` | Login por `/api/auth/login` o `/api/auth/sesion`. En un fallo, `detalles.motivo` es `USUARIO_INEXISTENTE`, `CUENTA_INACTIVA`, `CUENTA_BLOQUEADA` o `CONTRASENA_INCORRECTA`. `cuentaBloqueada: true` marca el intento que bloqueó la cuenta. El cliente siempre recibe el mismo 401. |
| `SESION_CERRADA` | `EXITO` | Cierre de la sesión central (`/api/auth/cerrar-sesion` o `/connect/logout`) |
| `ACCESO_MODULO` | `EXITO` / `DENEGADO` | Entrada a un módulo por SSO. Se niega si el usuario no tiene rol en el módulo. |
| `CANJE_CODIGO` | `FALLO` | Código inválido o ya usado, PKCE incorrecto o sesión vencida en `/connect/token` |
| `TOKEN_SERVICIO` | `EXITO` / `DENEGADO` | Token de servicio emitido, o negado a una aplicación sin permiso |
| `AUTENTICACION_CLIENTE` | `FALLO` | `client_id` desconocido o secreto incorrecto |
| `TOKEN_INVALIDO` | `FALLO` | Token alterado, vencido o con otra firma en la API de SEG (`motivo`: `TOKEN_EXPIRADO`, `FIRMA_INVALIDA`, etc.) |
| `ACCESO_DENEGADO` | `DENEGADO` | Token válido sin el rol requerido (403). `recurso` es el método y la ruta. |
| `USUARIO_CREADO`, `ROL_CREADO`, `APLICACION_REGISTRADA`, `SECRETO_ROTADO` | `EXITO` | Administración hecha por un `SEG_ADMIN`, que queda como actor |

**Consulta (`SEG_ADMIN`):**

```
GET /api/bitacora?pagina=1&tamanoPagina=50&usuarioId=&actor=&modulo=&accion=&resultado=&desde=&hasta=
```

- Devuelve de la más reciente a la más antigua y se lee de la réplica.
- Todos los filtros son opcionales.
- `actor` busca por nombre de usuario, por el usuario intentado en un login o por `client_id`.
- `desde` incluye y `hasta` excluye; se escriben en ISO 8601 (`2026-12-10T00:00:00Z`).
- `tamanoPagina` admite hasta 200.

**Actividades de otros módulos:** lo que pasa dentro de cada módulo solo lo puede informar ese módulo.

- Los módulos pueden enviar actividades en tiempo real con `POST /api/bitacora/actividades`, autenticando con un token de servicio obtenido mediante `client_credentials`. SEG deriva `modulo_origen` y el actor de servicio del token; el módulo no puede atribuir el evento a otro módulo.
- Ejemplo de cuerpo (los campos `usuarioId`, `actorExternoId`, `recurso` y `detalles` son opcionales):

```json
{
  "accion": "EXPEDIENTE_CONSULTADO",
  "resultado": "EXITO",
  "usuarioId": "00000000-0000-4000-8000-000000000001",
  "recurso": "expediente/12345",
  "detalles": { "folio": "12345", "origen": "consulta" }
}
```

- Use `usuarioId` solo cuando sea el UUID de una persona registrada en SEG. Para identidades propias del módulo envíe `actorExternoId`; si omite ambos, el actor será el `client_id` del token. Se admite un objeto `detalles` de hasta 16 KB; nunca incluya contraseñas, secretos ni tokens. La respuesta es `200` al guardar, `400` si el JSON no cumple el contrato y `503` si no se pudo persistir.
- El evento queda con fecha UTC de recepción en SEG y se puede consultar con `GET /api/bitacora` (solo `SEG_ADMIN`).
- Con Quirófano está acordado que exponga `GET /api/externa/v1/bitacora-accesos` y que SEG lo consulte con su token de servicio (pendiente de implementar en `TAIH.Seguridad.WebJobs`).
- Los registros que lleguen así se guardan con `modulo_origen` igual al módulo que los envía.
- No se exportan reportes: todo queda en la base.

## Ambiente en red

```powershell
.\scripts\ejecutar-api-local.ps1 -Red
```

Escucha en `0.0.0.0:5089`, detecta la IP y la subred del equipo, acepta solo esa subred (`Seguridad:Proteccion:RedesPermitidas`) y publica el Discovery con la IP (`Jwt__UrlPublica`). Si falta la regla del firewall, imprime el comando para ejecutarlo una vez como administrador. Es HTTP sin cifrar: solo para la red de pruebas. En producción la API va detrás de un proxy inverso con HTTPS y `Jwt__UrlPublica=https://...`.
