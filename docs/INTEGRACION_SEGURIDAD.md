# Integración con Seguridad Informática (SEG)

Contrato común de autenticación para todos los módulos del hospital
(Trabajo Social, Expediente Clínico, Almacén, Quirófano, Farmacia y los demás).

> **Versión:** 1.3 · **Actualización:** 10 de diciembre de 2026 · **Estado:** contrato para integración de APIs y del inicio de sesión único
> **Cambios de esta versión:** conserva el contrato JWT y los 40 roles. **Ya están disponibles** el inicio de sesión único (SSO, OpenID Connect Authorization Code + PKCE, [sección 11](#11-inicio-de-sesión-único-sso)), los tokens de servicio en `POST /connect/token` ([sección 5](#5-tokens-de-servicio-módulo--módulo)) y el ambiente en red ([sección 8](#8-usuarios-y-ambiente-de-pruebas)). El Discovery ahora anuncia solo lo implementado. Cambia la dirección de los tokens de servicio: era `/api/auth/token`, ahora es `/connect/token`.
> **Repositorio:** `ITD-CoordinacionCC/TAIH_Seguridad`
> **Dudas:** por el canal del equipo de Seguridad. Las credenciales **nunca** se envían por chat ni por correo (ver [Secretos](#10-manejo-de-secretos)).

---

## 0. Estado de cada pieza

| Pieza | Estado | Sección |
|---|---|---|
| Login de personas (`POST /api/auth/login`) | ✅ Disponible | [2](#2-login-de-personas) |
| Firma RS256 con `kid` | ✅ Disponible | [1](#1-contrato-del-token) |
| JWKS (`/.well-known/jwks.json`) | ✅ Disponible | [3](#3-cómo-validar-los-tokens) |
| Discovery (`/.well-known/openid-configuration`) | ✅ Disponible; anuncia solo lo implementado | [3](#3-cómo-validar-los-tokens) |
| Librería `TAIH.Seguridad.SecurityLibrary` | ✅ Disponible | [4](#4-librería-taihseguridadsecuritylibrary) |
| Ambiente de pruebas en red | ✅ Disponible (HTTP en la red de pruebas; la URL se comparte por el canal del equipo) | [8](#8-usuarios-y-ambiente-de-pruebas) |
| Tokens de servicio (Client Credentials, `POST /connect/token`) | ✅ Disponible; requiere registrar la aplicación | [5](#5-tokens-de-servicio-módulo--módulo) |
| Inicio de sesión único (SSO: Authorization Code + PKCE) | ✅ Disponible; requiere registrar la aplicación | [11](#11-inicio-de-sesión-único-sso) |
| HTTPS en el ambiente compartido | 🟡 Pendiente (proxy inverso con certificado) | [8](#8-usuarios-y-ambiente-de-pruebas) |
| Permisos en el token | 🔵 Propuesta, decisión pendiente | [6](#6-permisos-en-el-token) |
| Catálogo de roles | ✅ Acordado para los 11 módulos; identificadores normalizados a ASCII | [7](#7-roles-acordados) |
| Renovación de token (`refresh_token`) | ⚪ No está prevista por ahora | [2](#2-login-de-personas) |

---

## 1. Contrato del token

| Dato | Valor |
|---|---|
| Algoritmo | **RS256** (no se acepta HS256 ni tokens sin firma) |
| Emisor (`iss`) | `hospital-seguridad` |
| Audiencia (`aud`) | `hospital-api` |
| Vigencia | 3600 segundos (60 minutos) |
| Encabezado | `alg = RS256`, `typ = JWT`, `kid` = identificador de la llave que firmó |

**Claims**

| Claim | Contenido | Ejemplo |
|---|---|---|
| `sub` | UUID del usuario en SEG | `3f0c…-…` |
| `personalUuid` | UUID del trabajador en Trabajo Social | `9a12…-…` |
| `rol` | Rol como `MODULO_CODIGO`. Se repite si el usuario tiene varios roles. | `EXP_MEDICO` |
| `modulo` | Código del módulo. Se repite si tiene acceso a varios. | `EXP` |
| `jti` | Identificador único del token | `c1d2…-…` |
| `iss`, `aud`, `nbf`, `exp` | Estándar JWT | — |

Ejemplo del contenido de un token de una médica de Expediente:

```json
{
  "sub": "3f0c6b1e-2a4d-4c55-9a7e-0b1c2d3e4f50",
  "personalUuid": "9a12b3c4-d5e6-47f8-9a0b-1c2d3e4f5a6b",
  "jti": "c1d2e3f4-a5b6-47c8-9d0e-1f2a3b4c5d6e",
  "rol": "EXP_MEDICO",
  "modulo": "EXP",
  "iss": "hospital-seguridad",
  "aud": "hospital-api",
  "nbf": 1781100000,
  "exp": 1781103600
}
```

**Importante**
- El token **no trae área**. Si su módulo limita por área, relacione el `sub` con el área de su lado.
- Si un usuario tiene roles en varios módulos, `rol` y `modulo` llegan como **lista**. Cada módulo debe buscar **sus** roles (los que empiezan con su código) y no tomar el primero.
- El contenido de un JWT se puede leer (no va cifrado): no le agreguen datos sensibles ni confíen en un token sin validar la firma.

---

## 2. Login de personas

```http
POST {host-seguridad}/api/auth/login
Content-Type: application/json

{ "nombreUsuario": "medico.prueba", "password": "••••••••" }
```

**Respuesta 200**

```json
{
  "data": {
    "type": "token",
    "attributes": {
      "accessToken": "<JWT>",
      "tokenType": "Bearer",
      "expiresIn": 3600,
      "modulos": [ { "modulo": "EXP", "rol": "EXP_MEDICO" } ]
    }
  }
}
```

| Código | Significado |
|---|---|
| 200 | Credenciales correctas |
| 400 | Datos con formato inválido |
| 401 | Credenciales incorrectas o cuenta inactiva. Tras **5 fallos** la cuenta se bloquea **15 minutos**. |
| 429 | Demasiados intentos desde la misma IP (10 por minuto) |

- `GET /api/auth/me` con `Authorization: Bearer <JWT>` devuelve los datos del usuario.
- **No hay renovación.** Al vencer el token, el usuario vuelve a iniciar sesión.
- **Este endpoint es para pruebas de API** (Postman, pruebas automatizadas, scripts). Las pantallas de los módulos **no** deben pedir usuario y contraseña: el usuario inicia sesión en SEG y entra a cada módulo por el SSO ([sección 11](#11-inicio-de-sesión-único-sso)).
- **Nunca pasen el token en la URL** (`...?token=eyJ...`): queda en el historial, en los registros del servidor y en las cabeceras `Referer`.
- No persistan el access token en `localStorage` ni `sessionStorage`.

---

## 3. Cómo validar los tokens

SEG publica sus llaves **públicas**. Con ellas se valida la firma, pero **no se pueden fabricar tokens**. No hay ningún secreto que repartir.

| Endpoint | Para qué |
|---|---|
| `GET {host-seguridad}/.well-known/openid-configuration` | Descubrimiento: emisor, JWKS y endpoints del SSO. **Recomendado.** |
| `GET {host-seguridad}/.well-known/jwks.json` | Llaves públicas (`kty`, `use`, `alg`, `kid`, `n`, `e`) |

En desarrollo, `{host-seguridad}` es `http://localhost:5089`. La URL del ambiente de pruebas en red se comparte en la [sección 8](#8-usuarios-y-ambiente-de-pruebas).

El Discovery anuncia exactamente lo que SEG tiene implementado y probado: `authorization_endpoint` (`/connect/authorize`), `token_endpoint` (`/connect/token`), `end_session_endpoint` (`/connect/logout`), `response_types_supported = ["code"]`, `code_challenge_methods_supported = ["S256"]`, `grant_types_supported = ["authorization_code", "client_credentials"]` y `scopes_supported = ["openid"]`. **No** hay `userinfo_endpoint` ni `refresh_token`.

### 3.1 Módulos en .NET

Paquete: `Microsoft.AspNetCore.Authentication.JwtBearer` (misma versión mayor que su .NET).

```csharp
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o =>
    {
        o.Authority = builder.Configuration["Seguridad:Url"];   // ej. http://localhost:5089
        o.Audience = "hospital-api";
        o.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        o.MapInboundClaims = false;                              // conserva "sub", "rol", "modulo"
        o.TokenValidationParameters.ValidIssuer = "hospital-seguridad";
        o.TokenValidationParameters.ValidAlgorithms = ["RS256"];
        o.TokenValidationParameters.RoleClaimType = "rol";
        o.TokenValidationParameters.NameClaimType = "sub";
        o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
    });

builder.Services.AddAuthorization();
```

Con `Authority`, el módulo descarga el JWKS, lo guarda en caché y lo vuelve a pedir solo si llega un `kid` desconocido. No hay que copiar ninguna llave.

Uso por rol:

```csharp
[Authorize(Roles = "EXP_MEDICO,EXP_ENFERMERIA")]
public IActionResult ConsultarExpediente(Guid pacienteUuid) { ... }
```

### 3.2 Módulos en otro lenguaje

Usen una librería JWT que acepte JWKS (por ejemplo `jose` en Node.js o `PyJWT` con `PyJWKClient` en Python) y validen **todo** esto:

1. La firma, con la llave del JWKS cuyo `kid` coincida con el del encabezado.
2. Que `alg` sea exactamente `RS256`. Rechacen `HS256` y `none`.
3. Que `iss` sea `hospital-seguridad` y `aud` sea `hospital-api`.
4. Que `exp` y `nbf` estén vigentes (tolerancia máxima de 30 s).
5. Guarden el JWKS en caché y vuelvan a pedirlo si aparece un `kid` nuevo.

### 3.3 Respuestas esperadas en su módulo

| Caso | Código |
|---|---|
| Sin token, firma inválida, emisor o audiencia incorrectos, o token expirado | **401** |
| Token válido, pero sin el rol que exige la operación | **403** |

### 3.4 Si SEG no está disponible

- Los tokens ya emitidos **siguen siendo válidos** hasta que expiren, porque su módulo valida con el JWKS guardado en caché.
- **No** se pueden iniciar sesiones nuevas ni obtener tokens nuevos.
- Por eso, la caché del JWKS es obligatoria: no consulten a SEG en cada petición.

### 3.5 Cambio de llave

- El `kid` cambia cuando SEG cambia su llave privada, y el JWKS publica la llave nueva.
- **Hoy el JWKS publica una sola llave.** Al cambiarla, los tokens firmados con la anterior dejan de validarse (como máximo, se pierden 60 minutos de sesión). Se avisará con anticipación.
- Está planeado publicar la llave anterior durante la transición, para que no se corte ninguna sesión.

---

## 4. Librería `TAIH.Seguridad.SecurityLibrary`

Protecciones HTTP comunes que cualquier módulo ASP.NET Core puede usar con dos líneas. **No valida el JWT**: para eso está la [sección 3.1](#31-módulos-en-net).

| Protección | Contra qué |
|---|---|
| Límite de peticiones por IP (global y de login) | DDoS, fuerza bruta, pruebas de carga abusivas (JMeter) |
| Límites de Kestrel (tamaño del cuerpo y tiempo de cabeceras) | Cuerpos gigantes, Slowloris |
| Cabeceras de seguridad (CSP, `X-Frame-Options`, `nosniff`, `no-store`…) | XSS, clickjacking, caché de tokens |
| Filtro por red (CIDR) | Tráfico fuera de la red del hospital |
| CORS con lista de orígenes | Llamadas desde páginas no autorizadas |

**Requisito:** .NET 10.

### 4.1 Instalación

**Opción A: referencia de proyecto (recomendada mientras se prueba)**

```powershell
git clone https://github.com/ITD-CoordinacionCC/TAIH_Seguridad.git ..\TAIH_Seguridad
```
```powershell
dotnet add src\MiModulo.Api reference ..\TAIH_Seguridad\src\TAIH.Seguridad.SecurityLibrary\TAIH.Seguridad.SecurityLibrary.csproj
```

**Opción B: paquete NuGet local**

```powershell
dotnet pack ..\TAIH_Seguridad\src\TAIH.Seguridad.SecurityLibrary -c Release -o C:\paquetes-taih
```
```powershell
dotnet nuget add source C:\paquetes-taih --name taih-local
```
```powershell
dotnet add src\MiModulo.Api package TAIH.Seguridad.SecurityLibrary --version 1.0.0
```

### 4.2 Uso en `Program.cs`

El orden importa: la protección va **antes** de la autenticación.

```csharp
using TAIH.Seguridad.SecurityLibrary;

builder.Services.AddTaihProteccion(builder.Configuration);
builder.Services.AddAuthentication(...).AddJwtBearer(...);   // sección 3.1
builder.Services.AddAuthorization();

var app = builder.Build();

app.UseTaihProteccion();      // cabeceras, filtro de red, CORS y límite de peticiones
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();
app.Run();
```

Si su módulo tiene su propio endpoint sensible (por ejemplo, un login), aplíquenle el límite estricto:

```csharp
[EnableRateLimiting(TaihProteccion.PoliticaLogin)]          // en un controlador
// o
app.MapPost("/login", ...).RequireRateLimiting(TaihProteccion.PoliticaLogin);   // en minimal API
```

### 4.3 Configuración (`appsettings.json` o variables de entorno)

```json
{
  "Seguridad": {
    "Url": "http://localhost:5089",
    "Proteccion": {
      "PeticionesPorMinutoPorIp": 300,
      "LoginPorMinutoPorIp": 10,
      "RedesPermitidas": [ "10.0.0.0/8", "192.168.0.0/16" ],
      "ProxiesConfiables": [ "10.0.0.5" ],
      "OrigenesPermitidos": [ "http://localhost:5173" ],
      "TamanoMaximoCuerpoBytes": 262144,
      "SegundosMaximosCabeceras": 15,
      "RutasApi": [ "/api", "/openapi" ]
    }
  }
}
```

| Opción | Predeterminado | Nota |
|---|---|---|
| `PeticionesPorMinutoPorIp` | 300 | Límite global por IP. Excedido → 429. |
| `LoginPorMinutoPorIp` | 10 | Solo cuenta los POST con la política `PoliticaLogin`. |
| `RedesPermitidas` | vacío = todas | IP local siempre permitida. Fuera de la red → 403. |
| `ProxiesConfiables` | vacío = sin proxy | IP o CIDR de su proxy inverso (nginx, IIS). **Obligatorio si hay proxy**: sin él, todos los clientes comparten la IP del proxy, así que un solo atacante agota el límite de login de todo el hospital. Solo de esas IPs se acepta `X-Forwarded-For`/`X-Forwarded-Proto` (un salto); de cualquier otra se ignoran, para que nadie falsifique su IP. No admite `/0`. Se toma la última IP de `X-Forwarded-For`, la que agrega el proxy, así que funciona tanto si el proxy la agrega como si la reemplaza (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`, recomendado). |
| `OrigenesPermitidos` | vacío = sin CORS | URLs exactas de sus frontends. |
| `TamanoMaximoCuerpoBytes` | 262144 (256 KB) | Súbanlo solo si reciben archivos. |
| `SegundosMaximosCabeceras` | 15 | Contra Slowloris. |
| `RutasApi` | `/api`, `/openapi` | Rutas JSON con CSP estricta. El resto se trata como página. |
| `CspApi`, `CspPaginas` | estrictas | Solo cámbienlas si su frontend lo requiere; no agreguen `'unsafe-inline'`. |

Equivalente en variables de entorno: `Seguridad__Proteccion__PeticionesPorMinutoPorIp=300`, `Seguridad__Proteccion__OrigenesPermitidos__0=http://...`

---

## 5. Tokens de servicio (módulo → módulo)

> ✅ **Disponible.** Pidan su registro a SEG ([sección 11.1](#111-registro-de-su-aplicación)) marcando "tokens de servicio".

- **SEG es el único emisor**, también para los tokens de servicio. Ningún módulo firma tokens que otros deban aceptar, y no se comparten llaves de firma.
- Flujo **OAuth 2.0 Client Credentials** (RFC 6749 §4.4): cada backend tiene su `client_id` y su `client_secret`. El secreto **solo** vive en el backend; nunca en un frontend.

```http
POST {host-seguridad}/connect/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64(client_id:client_secret)

grant_type=client_credentials
```

También se acepta el secreto en el formulario (`client_id=...&client_secret=...`), pero no los dos métodos a la vez.

```json
{ "access_token": "<JWT RS256>", "token_type": "Bearer", "expires_in": 3600 }
```

| Código | `error` | Significado |
|---|---|---|
| 200 | — | Token emitido |
| 400 | `unauthorized_client` | Su aplicación no tiene permitido pedir tokens de servicio |
| 400 | `unsupported_grant_type` / `invalid_request` | Parámetros incorrectos |
| 401 | `invalid_client` | `client_id` desconocido, inactivo o secreto incorrecto |
| 429 | — | Más de 60 peticiones por minuto desde la misma IP |

Pidan un token, **reutilícenlo** hasta poco antes de `expires_in` y entonces pidan otro; no pidan uno por cada llamada.

El token de servicio se valida **igual** que el de personas (sección 3): mismo emisor, audiencia y JWKS. Lo que se distingue:

| Claim | Valor |
|---|---|
| `sub` y `client_id` | `client_id` de la aplicación que llama (ej. `alm-backend`) |
| `modulo` | Código del módulo que llama (ej. `ALM`) |
| `rol` | `SERVICIO` |
| `personalUuid` | No va (no es una persona) |

En el módulo que **recibe** la llamada, autoricen los endpoints de integración con el rol `SERVICIO` y revisen el `modulo` que llama, por ejemplo `[Authorize(Roles = "SERVICIO")]` más una política que acepte solo `modulo = ALM`. Un token de servicio nunca debe pasar las reglas pensadas para personas (no trae `personalUuid`).

---

## 6. Permisos en el token

> 🔵 **Propuesta, decisión pendiente.** Hoy el token solo trae `rol` y `modulo`.

Propuesta: que SEG administre los permisos de cada rol (ya existen las tablas `permiso` y `rol_permiso`) y los incluya en el token como lista:

```json
{
  "rol": "ALM_ALMACENISTA",
  "modulo": "ALM",
  "permiso": [ "almacen.inventario.leer", "almacen.recepcion.gestionar" ]
}
```

Falta acordar entre todos:

1. **Nombre del claim:** `permiso` (repetido, como `rol`) o `permisos`.
2. **Formato del código:** `modulo.recurso.accion` en minúsculas (lo que ya usa Almacén) o `MOD_RECURSO_ACCION`. Se respetarán los nombres exactos que cada módulo ya valide.
3. **Quién da de alta el catálogo:** cada módulo envía su lista de permisos y qué rol tiene cada uno.

Un permiso retirado sigue vigente en los tokens ya emitidos hasta que expiran (60 minutos como máximo).

---

## 7. Roles acordados

El claim `rol` contiene el identificador exacto del rol asignado al usuario. El claim `modulo` identifica el módulo al que pertenece ese rol. Si una persona tiene roles en varios módulos, ambos claims pueden aparecer como listas; cada módulo debe identificar y aplicar únicamente los roles que le corresponden.

**Convención de nombres:** todos los identificadores se escriben en mayúsculas, sin acentos ni caracteres especiales, y usan guion bajo (`_`) como separador. Los nombres descriptivos pueden llevar acentos en interfaces o documentación, pero nunca deben sustituir el identificador técnico enviado en el token.

| Módulo | Código | Roles acordados |
|---|---|---|
| Seguridad Informática | `SEG` | `SEG_ADMIN` |
| Trabajo Social | `TS` | `TS_TRABAJADOR_SOCIAL`, `TS_ADMIN` |
| Expediente Clínico | `EXP` | `EXP_REGISTRO`, `EXP_MEDICO`, `EXP_ENFERMERIA`, `EXP_RESPONSABLE`, `EXP_ADMIN` |
| Almacén | `ALM` | `ALM_ALMACENISTA`, `ALM_SUPERVISOR_ALMACEN`, `ALM_RESPONSABLE_INVENTARIO`, `ALM_CALIDAD`, `ALM_RESPONSABLE_DISPOSICION` |
| Quirófano | `QX` | `QX_JEFE`, `QX_CIRUJANO`, `QX_ANESTESIOLOGO`, `QX_ENFERMERIA`, `QX_APOYO`, `QX_LIMPIEZA` |
| Farmacia | `FAR` | `FAR_FARMACEUTICO`, `FAR_AUXILIAR_FARMACIA`, `FAR_SUPERVISOR_FARMACIA`, `FAR_RESPONSABLE_SANITARIO` |
| Urgencias | `URG` | `URG_RECEPCIONISTA`, `URG_ENFERMERO`, `URG_MEDICO`, `URG_ADMIN` |
| Banco de Sangre | `BS` | `BS_MEDICO`, `BS_ADMIN`, `BS_PERSONAL_BANCO` |
| Consulta Externa | `CE` | `CE_RECEPCION`, `CE_MEDICO`, `CE_ADMIN` |
| Imagenología | `IMG` | `IMG_MEDICO_SOLICITANTE`, `IMG_PERSONAL_IMAGENOLOGIA`, `IMG_ADMIN` |
| Piso Hospitalario | `HOS` | `HOS_ENFERMERO`, `HOS_MEDICO`, `HOS_JEFE_PISO`, `HOS_ADMIN` |

**Total: 40 roles acordados en 11 módulos.**
¿Falta un rol? Envíen módulo, identificador normalizado y nombre descriptivo; SEG lo dará de alta después de acordarlo con el equipo correspondiente. No creen variantes con acentos, espacios o diferencias de escritura para un mismo rol.

---

## 8. Usuarios y ambiente de pruebas

- **URL del ambiente en red:** `http://<IP-de-SEG>:5089`. La IP exacta se comparte por el canal del equipo cada vez que se levanta el ambiente (puede cambiar si cambia la red). Sus equipos deben estar **en la misma red** que SEG.
  - Portal y pantalla de login: `{url}/`
  - Login para pruebas de API: `{url}/api/auth/login`
  - Discovery: `{url}/.well-known/openid-configuration`
  - JWKS: `{url}/.well-known/jwks.json`
  - SSO y tokens de servicio: `{url}/connect/authorize`, `{url}/connect/token`, `{url}/connect/logout`
- Configuren la URL de SEG **por ambiente** (variable de entorno o `appsettings.{Ambiente}.json`), nunca fija en el código.
- La API solo acepta tráfico de la red local de pruebas; desde otra red responde `403`.
- **El ambiente de pruebas usa HTTP sin cifrar.** Solo sirve para la red del laboratorio y con datos de prueba. En .NET esto obliga a poner `RequireHttpsMetadata = false` **solo** en desarrollo. El ambiente compartido definitivo irá detrás de un proxy con HTTPS y entonces la URL cambiará a `https://`.
- **Usuarios de prueba:** se solicitará un usuario por cada rol que cada equipo necesite probar, con `personalUuid` de prueba claramente identificado. En producción, `personalUuid` debe corresponder al trabajador real registrado en Trabajo Social.
- Las contraseñas de prueba se entregan por enlace de un solo uso (sección 10).

| Módulo | Usuarios de prueba solicitados |
|---|---|
| Seguridad Informática | `SEG_ADMIN` |
| Trabajo Social | `TS_TRABAJADOR_SOCIAL`, `TS_ADMIN` |
| Expediente Clínico | Uno por cada rol `EXP_*` (`EXP_REGISTRO`, `EXP_MEDICO`, `EXP_ENFERMERIA`, `EXP_RESPONSABLE`, `EXP_ADMIN`) |
| Almacén | `ALM_ALMACENISTA` y `ALM_SUPERVISOR_ALMACEN` (dos personas distintas, para probar que quien reporta una merma no la autoriza); los demás roles cuando se requieran para sus pruebas |
| Quirófano | Uno por cada rol `QX_*`, según los escenarios que pruebe el equipo |
| Farmacia | Uno por cada rol `FAR_*`, según los escenarios que pruebe el equipo |
| Urgencias | Uno por cada rol `URG_*`, según los escenarios que pruebe el equipo |
| Banco de Sangre | Uno por cada rol `BS_*`, según los escenarios que pruebe el equipo |
| Consulta Externa | Uno por cada rol `CE_*`, según los escenarios que pruebe el equipo |
| Imagenología | Uno por cada rol `IMG_*`, según los escenarios que pruebe el equipo |
| Piso Hospitalario | Uno por cada rol `HOS_*`, según los escenarios que pruebe el equipo |

**UUID de áreas (provisionales):** Farmacia Central `00000000-0000-4000-8000-000000005109`, Urgencias `a996c0a7-cef4-4540-a59a-653a49bf41fd`. Banco de Sangre: pendiente. SEG no mantiene el catálogo de áreas; se avisará qué equipo lo publicará.

---

## 9. Respuestas por módulo

El catálogo definitivo para los 11 módulos es el de la [sección 7](#7-roles-acordados). Los identificadores de rol se deben usar exactamente como aparecen ahí, sin acentos. La solicitud de usuarios de prueba se resume en la [sección 8](#8-usuarios-y-ambiente-de-pruebas).

### Trabajo Social
- ✅ RS256, `hospital-seguridad`, `hospital-api` y claim `rol`: correcto.
- ✅ Publicamos **ambos**: OIDC Discovery (recomendado) y JWKS (sección 3). La URL base se comparte en la sección 8.
- ✅ Tokens de servicio: disponibles por Client Credentials en `POST /connect/token` (sección 5). Pidan su registro (sección 11.1) para recibir `client_id` y `client_secret`.
- ✅ Roles: `TS_TRABAJADOR_SOCIAL` y `TS_ADMIN`.

### Almacén
- ✅ Emisor `hospital-seguridad` y audiencia `hospital-api` se mantienen.
- ✅ Usen la URL de JWKS/Discovery (sección 3); no hace falta copiar la llave. Sí usamos `kid`, y viene en el encabezado de cada token.
- 🔵 Claim de permisos: propuesta en la sección 6. Su tabla de permisos se respetará con los nombres exactos.
- ✅ Tokens de servicio: disponibles (sección 5).
- ✅ Validar el `sub` contra el área y contra la autoautorización de mermas: de acuerdo.

### Expediente Clínico
- ⚠️ **Se reemplaza el acuerdo anterior:** ya no se comparte ninguna llave. La opción elegida es **(b) RS256 con llave pública**.
- ✅ Login, vigencia y respuesta: sección 2. Sin renovación por ahora.
- ✅ Roles: sección 7.
- ✅ Tokens de servicio de otros módulos: los emitirá SEG (sección 5), así que solo tendrán que aceptar el emisor `hospital-seguridad`.

### Quirófano
- ⚠️ **Se reemplaza el acuerdo anterior:** no habrá llaves compartidas ni emisores por módulo (`hospital-quirofano`). Los tokens de servicio los emite SEG (sección 5).
- ✅ Roles: sección 7.
- ✅ Bitácora: `GET /api/externa/v1/bitacora-accesos`. Pedimos incluir los intentos rechazados. SEG la consultará con su propio token de servicio.
- ✅ Inicio de sesión con el portal central SEG: disponible por OpenID Connect Authorization Code + PKCE (sección 11). **No transporten el token en la URL.**

---

## 10. Manejo de secretos

- **Nunca** por WhatsApp, Discord, correo ni dentro del repositorio.
- Contraseñas de prueba y `client_secret`: por **enlace de un solo uso que caduque** (por ejemplo, Bitwarden Send) o en persona.
- Quien los recibe los guarda en **variables de entorno** o en un gestor de secretos, nunca en `appsettings.json`.
- Credenciales distintas para pruebas y producción.
- Si un secreto se filtra, avisen a SEG de inmediato para revocarlo.
- La llave pública (JWKS) **no** es secreta: se puede consultar libremente.

---

## 11. Inicio de sesión único (SSO)

SEG es el portal principal del hospital. El usuario inicia sesión **una sola vez** en SEG y entra a cada módulo sin volver a escribir su contraseña. Cada módulo conserva su frontend, su API y su base de datos.

El protocolo es estándar: **OpenID Connect Authorization Code + PKCE (S256)**. Cualquier librería OIDC lo sabe usar; no hace falta programarlo a mano.

```
Usuario ──► Módulo (sin sesión) ──302──► SEG /connect/authorize
                                           │ ¿hay sesión de SEG?  no → pantalla de login de SEG
                                           │                      sí → sigue
                                           ▼
Módulo /signin-oidc?code=...&state=... ◄──302── SEG
   │ (backend) POST /connect/token  code + code_verifier + secreto
   ▼
access_token (JWT RS256, igual al de la sección 1) + id_token
   │
   ▼
El módulo crea SU propia sesión (cookie HttpOnly) y usa el access_token contra su API.
```

### 11.1 Registro de su aplicación

SEG solo atiende aplicaciones **registradas**. Envíen por el canal del equipo:

| Dato | Ejemplo | Notas |
|---|---|---|
| `client_id` deseado | `exp-web` | Minúsculas, números y guiones; 3 a 60 caracteres |
| Nombre visible | `Expediente Clínico` | Es el texto del botón "Abrir" en el portal |
| Módulo | `EXP` | Solo entran usuarios con algún rol de ese módulo |
| Tipo | `CONFIDENCIAL` o `PUBLICA` | Ver abajo |
| URIs de retorno | `http://192.168.1.80:5000/signin-oidc` | Dirección **exacta** (esquema, IP, puerto y ruta). Sin comodines ni `#` |
| URIs de cierre de sesión | `http://192.168.1.80:5000/signout-callback-oidc` | A dónde regresar después de cerrar sesión |
| Página de inicio (opcional) | `http://192.168.1.80:5000/` | Aparece como botón "Abrir" en el portal SEG |
| ¿Tokens de servicio? | Sí / No | Sección 5. Solo para `CONFIDENCIAL` |

- **`CONFIDENCIAL`** (recomendado): su aplicación tiene **backend** (ASP.NET, Node, Spring…). Recibe un `client_secret` que solo vive en el servidor. Es el modelo **BFF**: el navegador nunca ve los tokens, solo la cookie de sesión de su backend.
- **`PUBLICA`**: frontend puro (SPA) sin backend. No tiene secreto; su única protección es PKCE. Úsenlo solo si de verdad no tienen backend.

El `client_secret` se muestra **una sola vez** y se entrega por enlace de un solo uso ([sección 10](#10-manejo-de-secretos)). Si se pierde o se filtra, SEG genera uno nuevo y el anterior deja de funcionar de inmediato.

### 11.2 Paso 1: enviar al usuario a SEG

```http
GET {host-seguridad}/connect/authorize
    ?client_id=exp-web
    &response_type=code
    &redirect_uri=http%3A%2F%2F192.168.1.80%3A5000%2Fsignin-oidc
    &scope=openid
    &state=<aleatorio, guardado por ustedes>
    &nonce=<aleatorio, guardado por ustedes>
    &code_challenge=<BASE64URL(SHA256(code_verifier))>
    &code_challenge_method=S256
```

| Parámetro | Obligatorio | Notas |
|---|---|---|
| `client_id`, `redirect_uri` | Sí | Deben coincidir **exactamente** con el registro. Si no, SEG muestra un error y **no** redirige |
| `response_type` | Sí | Solo `code` |
| `code_challenge` + `code_challenge_method=S256` | Sí | PKCE obligatorio; `plain` no se acepta |
| `state` | Muy recomendado | Protege contra CSRF; comprueben que regresa igual |
| `scope=openid` + `nonce` | Recomendado | Para recibir el `id_token` |
| `prompt` | No | `none`: no mostrar pantalla (si no hay sesión, regresa `login_required`). `login`: obliga a escribir la contraseña otra vez |

Respuesta (siempre a su `redirect_uri`):

- Éxito: `?code=...&state=...&iss=hospital-seguridad`. El código vale **60 segundos** y **una sola vez**.
- Error: `?error=...&error_description=...&state=...&iss=hospital-seguridad`

| `error` | Cuándo |
|---|---|
| `access_denied` | El usuario no tiene ningún rol en el módulo de su aplicación |
| `login_required` | Se usó `prompt=none` y no había sesión en SEG |
| `invalid_request` | Falta PKCE o hay parámetros inválidos |
| `unsupported_response_type` | `response_type` distinto de `code` |

### 11.3 Paso 2: canjear el código (desde su backend)

```http
POST {host-seguridad}/connect/token
Content-Type: application/x-www-form-urlencoded
Authorization: Basic base64(client_id:client_secret)      ← solo CONFIDENCIAL

grant_type=authorization_code
&code=<code>
&redirect_uri=http%3A%2F%2F192.168.1.80%3A5000%2Fsignin-oidc
&code_verifier=<el valor original>
```

Una aplicación `PUBLICA` manda `client_id` en el formulario y no manda secreto. SEG permite CORS en `/connect/token` **solo** para los orígenes de las URIs de retorno registradas.

```json
{
  "access_token": "<JWT RS256, mismo contrato de la sección 1>",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token": "<JWT RS256>",
  "scope": "openid"
}
```

El código se rechaza con `400 invalid_grant` si ya se usó, expiró, es de otra aplicación, la `redirect_uri` no coincide, el `code_verifier` no corresponde o la sesión de SEG se cerró en esos segundos.

**`id_token`**: dice quién inició sesión. Validen firma (JWKS), `iss = hospital-seguridad`, **`aud` = su `client_id`** (no `hospital-api`) y que `nonce` sea el que enviaron. Claims: `sub`, `personalUuid`, `preferred_username`, `sid`, `auth_time`, `nonce`.

**`access_token`**: es el mismo JWT de la sección 1 (`aud = hospital-api`, `rol`, `modulo`). Es el que su frontend o backend manda a **su API** con `Authorization: Bearer`.

### 11.4 Paso 3: la sesión en su módulo

- Con backend (`CONFIDENCIAL`, recomendado): guarden los tokens **en el servidor** y den al navegador solo una cookie de sesión propia `HttpOnly`, `Secure` (cuando haya HTTPS) y `SameSite=Lax`. Su backend llama a su API con el `access_token`.
- Sin backend (`PUBLICA`): mantengan el token **en memoria** (una variable), nunca en `localStorage` ni `sessionStorage`. Al recargar la página, repitan el paso 1 con `prompt=none`; como la sesión de SEG sigue abierta, vuelven sin pedir contraseña.
- **No hay `refresh_token`.** Cuando venza el `access_token` (60 min), repitan el paso 1 (con `prompt=none` si no quieren mostrar pantalla). La sesión de SEG dura **8 horas**.

### 11.5 Cerrar sesión

```http
GET {host-seguridad}/connect/logout
    ?client_id=exp-web                      (o id_token_hint=<id_token>)
    &post_logout_redirect_uri=<URI de cierre registrada>
    &state=<opcional>
```

Cierra la sesión central de SEG: **todos** los módulos dejarán de entrar sin contraseña. Borren también su propia cookie de sesión. Si `post_logout_redirect_uri` no está registrada, SEG lleva al usuario a su portal en lugar de redirigir.

### 11.6 Ejemplo en .NET (backend con `CONFIDENCIAL`)

```bash
dotnet add package Microsoft.AspNetCore.Authentication.OpenIdConnect
```

```csharp
builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie(options =>
    {
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
    })
    .AddOpenIdConnect(options =>
    {
        options.Authority = builder.Configuration["Seguridad:Url"];          // http://<IP-de-SEG>:5089
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment(); // solo HTTP en la red de pruebas
        options.ClientId = builder.Configuration["Seguridad:ClientId"];
        options.ClientSecret = builder.Configuration["Seguridad:ClientSecret"]; // variable de entorno, nunca en el repo
        options.ResponseType = "code";
        options.ResponseMode = "query";          // SEG responde por query string
        options.UsePkce = true;
        options.Scope.Clear();
        options.Scope.Add("openid");
        options.CallbackPath = "/signin-oidc";
        options.SignedOutCallbackPath = "/signout-callback-oidc";
        options.SaveTokens = true;               // el access_token queda en el servidor para llamar a su API
        options.MapInboundClaims = false;
        options.TokenValidationParameters.NameClaimType = "preferred_username";
    });
```

- Para llamar a su API: `var token = await HttpContext.GetTokenAsync("access_token");`
- Para cerrar sesión: `return SignOut(CookieAuthenticationDefaults.AuthenticationScheme, OpenIdConnectDefaults.AuthenticationScheme);`
- Su **API** sigue validando el `access_token` exactamente como en la sección 3.

En otros lenguajes usen una librería OIDC certificada (por ejemplo `openid-client` en Node, Spring Security OAuth2 Client, `oidc-client-ts` para SPA) con los mismos valores.

### 11.7 Reglas que no cambian

- No creen un login propio con usuario y contraseña para el acceso general del hospital.
- No transfieran JWT por URL, fragmentos ni enlaces.
- No guarden tokens en `localStorage` o `sessionStorage`.
- No emitan tokens propios para que otros módulos los acepten como identidad hospitalaria.
- El acceso desde el portal (botón "Abrir") **no** concede permisos: su API siempre revisa `modulo` y `rol` en el token.

### 11.8 Prueba de integración recomendada

1. Pidan su registro (11.1) y reciban su `client_id` y secreto.
2. Con un usuario de prueba de su módulo: entren a su aplicación → SEG pide contraseña → regresan con sesión.
3. Abran el portal SEG en otra pestaña: su módulo aparece con el botón "Abrir" y entra **sin** pedir contraseña.
4. Con un usuario **sin** roles en su módulo: deben recibir `access_denied`.
5. Cierren sesión en SEG: la siguiente entrada a su módulo vuelve a pedir contraseña.
6. Su API rechaza (`401`) un token alterado o vencido y (`403`) uno de otro módulo.
