# Guía de implementación para los módulos del hospital (TAIH)

> **Fuente de verdad:** el módulo de Seguridad Informática (SEG), repositorio `ITD-CoordinacionCC/TAIH_Seguridad`, contrato v1.3 ([INTEGRACION_SEGURIDAD.md](INTEGRACION_SEGURIDAD.md)).
> **Módulo de referencia:** Quirófano (`QX`), rama `develop`.
> **Entorno:** local (Windows, PostgreSQL 18 instalado, .NET 10).
> **Revisión:** 13 de diciembre de 2026, sobre las copias de `C:\Users\diego\Desktop\Modulos`.

Esta guía sirve para que un módulo al que le faltan piezas se alinee con SEG. Todo lo que aparece aquí se verificó en el código. Lo que no existe todavía está marcado como **🔵 Propuesta** o **❌ Faltante**.

---

## Índice

1. [Arquitectura y rol de SEG](#1-arquitectura-y-rol-de-seg)
2. [Diagnóstico de SEG: convenciones actuales](#2-diagnóstico-de-seg-convenciones-actuales)
3. [Diagnóstico de los módulos y módulo de referencia](#3-diagnóstico-de-los-módulos-y-módulo-de-referencia)
4. [Estándar de base de datos](#4-estándar-de-base-de-datos)
5. [Estándar de contratos: request y response](#5-estándar-de-contratos-request-y-response)
6. [Estándar de JWT y SSO](#6-estándar-de-jwt-y-sso)
7. [Checklist para completar un módulo](#7-checklist-para-completar-un-módulo)
8. [Arranque local y comprobación de ataques](#8-arranque-local-y-comprobación-de-ataques)
9. [Hallazgos por módulo y cómo corregirlos](#9-hallazgos-por-módulo-y-cómo-corregirlos)
10. [Decisiones pendientes](#10-decisiones-pendientes)

---

## 1. Arquitectura y rol de SEG

```
              ┌───────────────────────────── SEG :5089 ─────────────────────────────┐
 Navegador ──►│ /  (pantalla de login)        /connect/authorize  (SSO, code+PKCE)  │
              │ /api/auth/login               /connect/token      (code / client_credentials)
              │ /.well-known/jwks.json        /.well-known/openid-configuration    │
              │ /api/usuarios /api/roles /api/aplicaciones /api/bitacora  (SEG_ADMIN)
              │ POST /api/bitacora/actividades  (token de servicio de los módulos)  │
              └──────────────┬───────────────────────────────┬──────────────────────┘
                 firma RS256 │ (llave privada solo en SEG)    │ llave pública (JWKS, en caché)
                             ▼                                ▼
               Módulo A (QX :5107)  ── Bearer de servicio ──►  Módulo B (ALM, FAR, ...)
               valida iss/aud/alg/exp con JWKS             valida igual; autoriza por rol y modulo
```

- **SEG es el único emisor de tokens** (`iss = hospital-seguridad`, `aud = hospital-api`, RS256, 3600 s). Ningún módulo emite tokens propios ni comparte llaves.
- **Personas:** inician sesión en SEG (SSO) y llegan a cada módulo con un token que trae `sub`, `personalUuid`, `rol[]` y `modulo[]`.
- **Módulo a módulo:** cada módulo registra su aplicación en SEG y pide un token de servicio con `client_credentials` (`rol = SERVICIO`, `modulo = <su código>`, `sub = client_id`).
- **Validación:** cada módulo descarga el JWKS una vez, lo guarda en caché y valida localmente. Si SEG se cae, los tokens ya emitidos siguen siendo válidos hasta que expiren.
- **Puertos locales:** SEG 5089 y QX 5107 (verificados en sus `launchSettings.json`). La configuración de Piso usa ALM 5101, BS 5102, CE 5103, EXP 5104, FAR 5109, IMG 5027, TS 5110 y URG 5111; cada equipo debe confirmar el suyo. ⚠️ Piso apunta a SEG en `5108` ([sección 9](#9-hallazgos-por-módulo-y-cómo-corregirlos)).

---

## 2. Diagnóstico de SEG: convenciones actuales

### 2.1 Base de datos (`hospital_seguridad`, esquema `seguridad`)

Verificado en `scripts/hospital_seguridad_migrations.sql` (EF Core, migraciones `InitialAuthentication`, `CompleteSecuritySchema` y `AplicacionesClienteSso`).

| Convención | Cómo está en SEG |
|---|---|
| Motor | PostgreSQL. Docker usa `postgres:16-alpine`; en local hay PostgreSQL 18 |
| Esquema | Uno propio: `seguridad` |
| Tablas | `snake_case`, en **singular**: `usuario`, `rol`, `usuario_rol`, `permiso`, `rol_permiso`, `sesion_usuario`, `aplicacion_cliente`, `bitacora_actividad`, `evento_seguridad`, `hallazgo_seguridad`, `incidente_seguridad`, `alerta_seguridad`, `resultado_prueba_seguridad` |
| Llave primaria | `id uuid`, generado en .NET con `Guid.NewGuid()`. **No hay un `id` numérico interno** |
| Tablas puente | PK compuesta (`usuario_id, rol_id`) |
| Llaves foráneas | `<tabla>_id`. `ON DELETE` explícito (`CASCADE`, `RESTRICT` o `SET NULL`) |
| Fechas | `timestamp with time zone` con sufijo `_utc` (`creado_utc`, `actualizado_utc`, `fecha_utc`, `expira_utc`) |
| Estado / borrado | **No hay borrado lógico** (`eliminado_*`). Se usa `activo boolean` (`usuario`, `usuario_rol`, `aplicacion_cliente`) y `revocada_utc` en sesiones |
| Módulo | Columna `modulo varchar(10)` con el código (`SEG`, `QX`, …) en `rol`, `permiso` y `aplicacion_cliente`. **No existe una tabla de módulos** |
| Únicos e índices | `IX_<tabla>_<columnas>`, por ejemplo `IX_rol_modulo_codigo` y `IX_usuario_nombre_usuario` |
| Restricciones | `CHECK` con nombre `ck_<tabla>_<regla>`, por ejemplo `ck_aplicacion_tipo` |
| JSON | `jsonb` para los datos variables (`detalles`, `datos`) |
| Secretos | Solo hash: `password_hash` (PBKDF2) y `secreto_hash` (SHA-256 de un secreto aleatorio de 256 bits) |
| Lectura y escritura | CQRS: los comandos van a la primaria y las consultas a la réplica (`ConnectionStrings:SeguridadLectura`) |

### 2.2 Contratos HTTP

| Elemento | SEG |
|---|---|
| Éxito | `{ "data": ... }`; las listas paginadas agregan `"meta": { "pagina", "tamanoPagina", "total" }` (`GET /api/bitacora`) |
| Login | `{ "data": { "type": "token", "attributes": { "accessToken", "tokenType", "expiresIn", "modulos" } } }` |
| Error | `{ "errors": [ { "code", "title", "detail", "status" } ] }`: `code` en MAYÚSCULAS, `title` con el texto HTTP estándar y `detail` en español (`Contracts/ApiError.cs`). Es el formato CONTRATO-HOSPITAL v0.2 que también usan QX y FAR |
| 400 | Validación con FluentValidation y `InvalidModelStateResponseFactory`: `SOLICITUD_INVALIDA` |
| 401 / 403 | `TOKEN_INVALIDO` / `ACCESO_DENEGADO`, desde los eventos de JwtBearer |
| 429 | `DEMASIADAS_PETICIONES` con `Retry-After` |
| 500 | `ERROR_INTERNO` con la referencia `TraceIdentifier`. El detalle solo va al log, nunca al cliente |
| Nombres JSON | `camelCase` (`nombreUsuario`, `personalUuid`, `tamanoPagina`) |
| OAuth (`/connect/*`) | Formato estándar RFC 6749 (`access_token`, `error`, `error_description`) |

### 2.3 JWT y SSO

| Elemento | SEG (verificado en `Program.cs`, `JwtTokenIssuer.cs` y `ConnectController.cs`) |
|---|---|
| Firma | RS256; la llave debe tener un tamaño mínimo y se recomiendan 3072 bits (las que generan los scripts tienen 3072). Encabezado con `kid`. La llave privada vive en `secretos/` (ignorada por git y docker) |
| Validación propia | `ValidAlgorithms = [RS256]`, `RequireSignedTokens`, `RequireExpirationTime`, `ValidateLifetime`, `ClockSkew = 30 s`, `MapInboundClaims = false` |
| Arranque | Falla si `Issuer ≠ hospital-seguridad`, `Audience ≠ hospital-api` o `ExpiresInSeconds ≠ 3600` |
| Claims de persona | `sub`, `personalUuid`, `rol` (lista), `modulo` (lista), `jti`, `iss`, `aud`, `nbf`, `exp` |
| Claims de servicio | `sub = client_id`, `client_id`, `rol = SERVICIO`, `modulo` |
| SSO | Authorization Code con **PKCE S256 obligatorio**, `state` y `nonce` de hasta 500 caracteres, `redirect_uri` exacta y registrada |
| Sesión central | Cookie `taih_seg_sesion`: `HttpOnly`, `SameSite=Lax`, `Secure` en cuanto hay HTTPS, sin renovación deslizante. Solo guarda el Id de la sesión |
| Cierre | `GET /connect/logout` y `POST /api/auth/cerrar-sesion` revocan la sesión en la base |
| Renovación | Sin `refresh_token`: el usuario vuelve a pasar por `/connect/authorize` y, si la sesión central sigue viva, no escribe la contraseña |

### 2.4 Controles de seguridad (`TAIH.Seguridad.SecurityLibrary`)

| Ataque | Control en SEG | Dónde |
|---|---|---|
| SQLi | EF Core con LINQ (consultas con parámetros); no hay SQL armado concatenando texto. FluentValidation con listas blancas (`^[A-Za-z_]+$` en `accion`, `^[A-Za-z0-9]+$` en `modulo`, `Guid` tipado) | `Infrastructure/Persistence`, `ConsultarBitacora.cs` |
| XSS | CSP `default-src 'none'` en la API; en las páginas, `script-src 'self'` sin `unsafe-inline` ni `eval` y con `require-trusted-types-for 'script'`. También `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` y `Cache-Control: no-store` | `CabecerasSeguridadMiddleware` |
| CSRF | La API se autoriza con `Authorization: Bearer`, no con la cookie. La cookie del SSO es `SameSite=Lax` y `HttpOnly`. `[ApiController]` solo acepta JSON (un formulario de otro sitio recibe 415). CORS cerrado salvo los orígenes registrados de `/connect/token`. `state` y PKCE en el SSO | `SesionCentral.cs`, `CorsAplicaciones.cs` |
| DoS y fuerza bruta | 300 peticiones/min por IP (global); 10 POST/min por IP en el login; 60/min por IP en `/connect/token`; cuerpo de 256 KB como máximo; 15 s para recibir cabeceras (Slowloris); bloqueo de la cuenta tras 5 fallos durante 15 min | `TaihProteccion.cs`, `LoginHandler.cs` |
| Red | `RedesPermitidas` (CIDR). Vacía en local; el loopback siempre se acepta | `FiltroRed` |
| Proxy inverso | `ProxiesConfiables`: solo de esas IPs se acepta `X-Forwarded-For` (un salto); vacía, se ignora | `ProxiesConfiables`, `UseTaihProteccion` |
| Autenticación y autorización | 401 y 403 uniformes y registrados en la bitácora (`TOKEN_INVALIDO`, `ACCESO_DENEGADO`). Roles por endpoint (`[Authorize(Roles = "SEG_ADMIN")]`) | `Program.cs` |
| Secretos | Variables de entorno (`ConnectionStrings__Seguridad`, `Jwt__PrivateKeyPath`, `BootstrapAdmin__*`). `secretos/` está fuera de git y docker. Los secretos de cliente se muestran una sola vez | `scripts/ejecutar-api-local.ps1` |

---

## 3. Diagnóstico de los módulos y módulo de referencia

### 3.1 Comparativa (revisión estática del código)

✅ = presente y alineado · ⚠️ = presente con un riesgo · ❌ = no se encontró en el código · — = no aplica

| Módulo | Motor BD | JWKS de SEG | Solo RS256 | HS256 propio o llave común | Política por defecto (fallback) | Rate limit | Cabeceras (CSP/nosniff) | Límite de cuerpo | SSO PKCE | SecurityLibrary |
|---|---|---|---|---|---|---|---|---|---|---|
| **QX** Quirófano | PostgreSQL 18 (Dapper) | ✅ `Authority` | ✅ | ❌ no tiene (bien) | ✅ | ✅ por usuario o IP | API ❌ · Web ✅ | ❌ (30 MB de Kestrel) | ✅ Web | ❌ |
| **ALM** Almacén | PostgreSQL (Npgsql) | ✅ | ✅ | ⚠️ `AccesoLocal` (solo Development y con bandera) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **TS** Trabajo Social | SQL Server (Dapper) | ✅ `Authority`/`JwksUrl` | ✅ | ❌ (bien) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **FAR** Farmacia | PostgreSQL (EF Core) | ✅ esquema `Seguridad` | ✅ en ese esquema | ⚠️ esquema por defecto HS256 con llave común | Web ✅ | ❌ | Web ✅ | ❌ | ✅ Web | ❌ |
| **IMG** Imagenología | PostgreSQL (EF Core) | ✅ OIDC | ✅ | ❌ (bien) | ✅ | ✅ (librería) | ✅ (librería) | ✅ (librería) | ✅ | ✅ |
| **URG** Urgencias | MongoDB | ⚠️ `Authority` opcional | ❌ no se fuerza | ⚠️ `SigningKey` opcional | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ |
| **BS** Banco de Sangre | SQL Server | ✅ | ✅ | ❌ (bien) | ❌ | ✅ | ❌ | ✅ | ✅ | ❌ |
| **CE** Consulta Externa | PostgreSQL (Dapper) | ❌ | ❌ | ❌ **emite sus propios tokens HS256 con `iss = hospital-seguridad`** | ✅ | ✅ | Web ✅ | ❌ | ❌ | ❌ |
| **HOS** Piso Hospitalario | SQL Server (EF Core) | ⚠️ `UrlJwks` vacío | ✅ en modo Jwks | ⚠️ modo `Simetrica` | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **EXP** Expediente Clínico | — | ❌ | ❌ | — | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |

Notas:
- En los 10 módulos **no se encontró SQL concatenado** (`FromSqlRaw`, `ExecuteSqlRaw` o cadenas interpoladas con `SELECT/INSERT/UPDATE/DELETE`). Todos usan Dapper o EF Core con parámetros.
- Expediente Clínico solo tiene la plantilla (`Program.cs`, `appsettings.json` y el `.csproj`).
- `Html.Raw` aparece una vez, en `TAIH_Almacen.Web/Pages/Index.cshtml`, para serializar el catálogo de endpoints dentro de `<script type="application/json">`. `JsonSerializer` escapa `<`, `>` y `&` por defecto, así que no es explotable. Aun así conviene cambiarlo por un endpoint JSON.
- `innerHTML` aparece en `Farmacia.Web/wwwroot/js/ejemplos-demo.js` y en `TAIH_Imagenologia_Frontend/js/app.js`. Hay que revisar que solo inserten texto escapado ([sección 9](#9-hallazgos-por-módulo-y-cómo-corregirlos)).

### 3.2 Módulo de referencia: Quirófano

Se eligió Quirófano porque es el que más cumple con SEG **y además ya aplica el estándar de identidad que pide esta guía** (`id bigint` interno + `clave uuid` pública).

**Qué cumple (verificado en el código):**

| Área | Evidencia |
|---|---|
| BD | `id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` + `clave uuid NOT NULL UNIQUE DEFAULT uuidv7()` en todas las entidades de negocio (`database/scripts/001_salas.sql` … `024_*.sql`). Las llaves foráneas internas usan `bigint` (`sala_id bigint REFERENCES salas (id)`). Las referencias a otros módulos usan su UUID público, sin llave foránea (`paciente_uuid`, `personal_uuid`, `clave_origen`) |
| Scripts | Numerados `001_` a `024_`, aplicados en orden por la CI y por las pruebas (`BaseDatosPruebas.cs`) |
| Cuentas | `023_estandar_seguridad.sql` borra la tabla `cuentas`: Quirófano ya no emite tokens |
| JWT | `Authority = Seguridad:Url` (JWKS en caché), `Audience = hospital-api`, `ValidIssuer = hospital-seguridad`, `ValidAlgorithms = [RS256]`, `MapInboundClaims = false`, `RoleClaimType = rol`, `ClockSkew = 30 s` (`Quirofano.Api/DependencyContainer.cs`) |
| Autorización | `SetFallbackPolicy(RequireAuthenticatedUser)`: todo exige token salvo `/salud`. Las políticas por rol `QX_*` exigen además el claim `personalUuid`. Las políticas externas exigen `rol = SERVICIO` y el `modulo` de origen permitido (por ejemplo, `ConsultarAccesos` solo acepta `SERVICIO` + `SEG`) |
| Errores | Formato `{ errors: [ { code, title, detail, status } ] }` (`RespuestasError.cs`), con compatibilidad para los módulos que acordaron el formato anterior (`FormatoErroresAnterior`) |
| Rate limit | Global, de ventana fija, por usuario autenticado o por IP; 100 peticiones por 60 s (`LimitePeticiones:General`) |
| Bitácora | `UseBitacoraAccesos` registra todas las peticiones, también las rechazadas con 401, 403 y 429, sin guardar el query string ni el cuerpo |
| SSO | La Web usa OpenID Connect con PKCE contra SEG y cierra también la sesión de SEG |
| Secretos | `Seguridad:ClientSecret` por variable de entorno; el arranque falla si falta |

**Ajustes menores para quedar al 100 %:**

| # | Ajuste | Por qué | Cómo |
|---|---|---|---|
| QX-1 | Cabeceras de seguridad en la API (`nosniff`, CSP `default-src 'none'`, `X-Frame-Options`) | La API responde JSON sin `X-Content-Type-Options` | `AddTaihProteccion` + `UseTaihProteccion` ([sección 7, paso 6](#7-checklist-para-completar-un-módulo)) o un middleware igual al de SEG |
| QX-2 | Límite de cuerpo | Kestrel acepta 30 MB por defecto | `Seguridad:Proteccion:TamanoMaximoCuerpoBytes` con la librería, o `KestrelServerOptions.Limits.MaxRequestBodySize` |
| QX-3 | `UseRateLimiter` antes de `UseAuthentication` para las peticiones anónimas | Hoy las peticiones sin token también se limitan por IP (bien), pero las que traen tokens inválidos pasan primero por la validación criptográfica | Agregar un limitador por IP previo (lo trae la librería) y conservar el limitador por usuario |
| QX-4 | Cabecera `Server: Kestrel` | Revela la tecnología | `kestrel.AddServerHeader = false` (lo hace la librería) |
| QX-5 | Swagger siempre activo | `UseSwagger()` no depende del entorno | Envolverlo en `if (app.Environment.IsDevelopment())` |

El resultado de la prueba en vivo de Quirófano contra SEG está en la [sección 8.4](#84-resultados-obtenidos).

---

## 4. Estándar de base de datos

### 4.1 Identidad: `id` interno oculto + `uuid` público

**Regla.** Toda entidad de negocio tiene dos identificadores:

| Columna | Tipo PostgreSQL | Tipo SQL Server | Uso |
|---|---|---|---|
| `id` | `bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` | `BIGINT IDENTITY(1,1) PRIMARY KEY` | **Solo dentro de la base y del repositorio**: llaves foráneas, joins e índices. Nunca sale en un DTO, una URL, un log de auditoría externo, un evento ni un token |
| `uuid` | `uuid NOT NULL UNIQUE` (UUID v7) | `UNIQUEIDENTIFIER NOT NULL UNIQUE` | **Identificador público**: rutas (`/api/.../{uuid}`), cuerpos JSON, referencias desde otros módulos y trazabilidad |

> Quirófano llama `clave` a la columna pública y Trabajo Social `uuid`. Para módulos nuevos se recomienda `uuid`; un módulo existente puede conservar `clave` mientras la exponga en JSON como `uuid` o `<entidad>Uuid`.

**Generación del UUID.** Se usa UUID v7 (ordenado en el tiempo: los índices se fragmentan menos que con v4):
- En .NET 9 o posterior: `Guid.CreateVersion7()`.
- En PostgreSQL 18: `DEFAULT uuidv7()`. SEG en Docker usa PostgreSQL 16, que no tiene `uuidv7()`: ahí se genera en .NET o con `DEFAULT gen_random_uuid()` (v4).
- En SQL Server: lo genera la aplicación (`NEWSEQUENTIALID()` no es v7 y además es predecible).

**Cuándo usar cada uno:**

| Situación | Se usa |
|---|---|
| Ruta o query de la API (`GET /api/externa/v1/cirugias/{folio}`) | `uuid` o un folio público, nunca el `id` |
| Respuesta JSON | `uuid` (o `<entidad>Uuid`) |
| Llave foránea dentro del mismo módulo | `id` (`cirugia_id bigint REFERENCES cirugias (id)`) |
| Referencia a una entidad **de otro módulo** | Su `uuid` público, **sin llave foránea** (`paciente_uuid`, `personal_uuid`). Cada módulo es dueño de su base |
| Bitácora o eventos hacia SEG | `uuid` del recurso y código del módulo |
| Claims del JWT | `sub` (UUID del usuario en SEG), `personalUuid` (UUID del trabajador en TS) y `modulo` (código) |

**Cómo se resuelve de forma segura (uuid → id):**

1. La API recibe el `uuid` con tipo `Guid` en la firma del endpoint. Si no tiene formato de UUID, el model binding responde 400 antes de llegar a la base.
2. El repositorio lo traduce dentro de la misma consulta, con parámetros:
   ```sql
   SELECT c.id, c.clave, s.clave AS sala_uuid
   FROM cirugias c JOIN salas s ON s.id = c.sala_id
   WHERE c.clave = @Clave;               -- Dapper: new { Clave = folio }
   ```
3. Si no existe, o existe pero el usuario no tiene permiso sobre ella, se responde **404** en ambos casos, para no confirmar que existe.
4. El `id` se queda en el modelo de dominio o de persistencia; los DTO de respuesta solo tienen el `uuid`.

**Excepción en SEG.** Las tablas de SEG ya usan `id uuid` como PK, y ese `id` es el `sub` del token, que ya consumen 10 módulos. Un UUID no es enumerable, así que cumple el objetivo de seguridad de la regla. **No se propone migrar las tablas existentes de SEG.** Las tablas nuevas de SEG (empezando por `modulo`, sección 4.2) siguen la regla `id bigint` + `uuid`.

### 4.2 Catálogo de módulos (`seguridad.modulo`) — 🔵 Propuesta

Hoy el módulo es solo un texto (`modulo varchar(10)`) en `rol`, `permiso`, `aplicacion_cliente`, `bitacora_actividad` y `evento_seguridad`, sin una tabla que lo valide. Se propone esta tabla en la base de SEG:

```sql
-- Catálogo de módulos del hospital. SEG es su dueño; los demás módulos lo consultan, no lo copian.
CREATE TABLE seguridad.modulo (
    id                bigint       GENERATED ALWAYS AS IDENTITY PRIMARY KEY,   -- interno, nunca se expone
    uuid              uuid         NOT NULL,                                    -- público y estable entre entornos
    codigo            varchar(10)  NOT NULL,                                    -- el que viaja en el claim "modulo"
    nombre            varchar(100) NOT NULL,
    descripcion       varchar(500),
    url_base          varchar(300),                                             -- URL de su API en este entorno
    entorno           varchar(15)  NOT NULL DEFAULT 'LOCAL',
    version_contrato  varchar(20)  NOT NULL DEFAULT '1.3',                      -- versión del contrato SEG que implementa
    version_modulo    varchar(30),                                              -- versión desplegada del módulo
    activo            boolean      NOT NULL DEFAULT true,
    creado_utc        timestamptz  NOT NULL DEFAULT now(),
    actualizado_utc   timestamptz  NOT NULL DEFAULT now(),
    eliminado_utc     timestamptz,                                              -- borrado lógico: nunca se borra un módulo con historial
    CONSTRAINT uq_modulo_uuid   UNIQUE (uuid),
    CONSTRAINT uq_modulo_codigo UNIQUE (codigo),
    CONSTRAINT ck_modulo_codigo  CHECK (codigo ~ '^[A-Z]{2,10}$'),
    CONSTRAINT ck_modulo_entorno CHECK (entorno IN ('LOCAL', 'PRUEBAS', 'PRODUCCION')),
    CONSTRAINT ck_modulo_eliminado CHECK (eliminado_utc IS NULL OR NOT activo)
);
CREATE INDEX ix_modulo_activo ON seguridad.modulo (activo) WHERE eliminado_utc IS NULL;
```

**Datos iniciales propuestos** (los 11 módulos de la sección 7 del contrato). Los UUID son **fijos y son los mismos en todos los entornos**: los módulos pueden guardarlos en su configuración. Son valores propuestos; quedan firmes cuando el equipo los apruebe.

```sql
INSERT INTO seguridad.modulo (uuid, codigo, nombre) VALUES
    ('01a26e13-7058-7de9-a4ec-7baa67903da0', 'SEG', 'Seguridad Informática'),
    ('01a26e13-705f-785f-95d5-eb2252d40e90', 'TS',  'Trabajo Social'),
    ('01a26e13-7060-7cb7-be9c-d1364e3f8144', 'EXP', 'Expediente Clínico'),
    ('01a26e13-7060-7ea3-84de-c688f509738c', 'ALM', 'Almacén'),
    ('01a26e13-7060-7de8-8aec-5380bc1676cd', 'QX',  'Quirófano'),
    ('01a26e13-7060-7dd8-87b3-3ff3109ab434', 'FAR', 'Farmacia'),
    ('01a26e13-7060-75b3-b6df-62b484d989f2', 'URG', 'Urgencias'),
    ('01a26e13-7060-76cd-b847-c9d45a9bdaf8', 'BS',  'Banco de Sangre'),
    ('01a26e13-7060-7a6e-8500-1caf659b7bb2', 'CE',  'Consulta Externa'),
    ('01a26e13-7061-7785-a45d-ea921cb65298', 'IMG', 'Imagenología'),
    ('01a26e13-7061-7a0a-8070-763657a11018', 'HOS', 'Piso Hospitalario')
ON CONFLICT (codigo) DO NOTHING;
```

**Uso de cada identificador del módulo:**

| Identificador | Dónde |
|---|---|
| `id` | Solo dentro de SEG. Fase 2 (opcional): `rol.modulo_id`, `permiso.modulo_id` y `aplicacion_cliente.modulo_id` como llaves foráneas en lugar del texto |
| `uuid` | Contratos y trazabilidad entre servicios: catálogo público (`GET /api/modulos`, propuesto), configuración de cada módulo y reportes |
| `codigo` | El claim `modulo` del JWT, los prefijos de rol (`QX_*`), `modulo_origen` en la bitácora y los `client_id`. **No cambia**: los 10 módulos ya lo usan |

**Plan de adopción sin romper nada:**

1. Migración EF `CatalogoModulos`: crea la tabla y los datos iniciales. No toca las columnas actuales.
2. Validación en la aplicación: `CreateRoleCommand` y el registro de aplicaciones verifican que el `modulo` exista y esté activo.
3. Fase 2 (opcional): agregar `modulo_id bigint REFERENCES seguridad.modulo (id)`, llenarla con un `UPDATE ... FROM` y, cuando todo lea de ella, convertir la columna de texto en una columna derivada o quitarla.
4. `GET /api/modulos` (sin token o con cualquier token válido) devuelve `uuid`, `codigo`, `nombre`, `versionContrato` y `activo`. **Nunca** devuelve `id`. Hoy `GET /api/modulos/{modulo}` solo devuelve los roles del token para ese módulo (`ModulosController.cs`).

> Esta propuesta **modifica SEG** (entidades, DbContext, migración y controlador). No se aplicó: requiere la aprobación del equipo ([sección 10](#10-decisiones-pendientes)).

### 4.3 Nomenclatura y estructura

| Regla | Estándar |
|---|---|
| Base por módulo | `hospital_<modulo>` (por ejemplo `hospital_seguridad`, `hospital_farmacia`), con su réplica de lectura si aplica |
| Esquema | Uno propio por módulo o por subdominio (`seguridad`, `controlados`); no usar `public` ni `dbo` para el negocio en módulos nuevos |
| Tablas | `snake_case`, sin acentos ni `ñ` (`anio`, `contrasena`). SEG usa singular y QX plural: **dentro de un módulo, uno solo de los dos**. Para módulos nuevos, singular (como SEG) |
| Columnas | `snake_case`. Llaves foráneas internas `<tabla>_id`; referencias externas `<entidad>_uuid` |
| Fechas | `timestamptz` / `datetimeoffset` en UTC, con sufijo `_utc`. La hora local solo se calcula al mostrarla (QX usa `Hospital:ZonaHoraria`) |
| Auditoría mínima | `creado_utc`, `actualizado_utc` y, donde haya responsable, `creado_por_uuid` (el `personalUuid` del token) |
| Borrado | Lógico, con `activo` y/o `eliminado_utc`, en catálogos y en cualquier entidad con historial clínico o legal. El borrado físico solo para datos temporales (códigos, sesiones vencidas) |
| Enumeraciones | `varchar` + `CHECK (col IN (...))` con nombre `ck_<tabla>_<columna>`. Valores en MAYÚSCULAS |
| Únicos | `uq_<tabla>_<columnas>`; índices `ix_<tabla>_<columnas>` (SEG conserva el formato `IX_` de EF) |
| Integridad | Toda llave foránea interna con `ON DELETE` explícito. Nunca llaves foráneas entre bases de distintos módulos |
| Secretos | Nunca en texto plano: hash (PBKDF2 o Argon2 para contraseñas, SHA-256 para secretos aleatorios) |
| Datos sensibles | El JWT no trae datos clínicos; los logs no guardan cuerpos, tokens ni contraseñas |

### 4.4 Migraciones y datos locales

- **Scripts versionados e idempotentes**, numerados (`001_...sql`, como QX) o como migraciones EF exportadas con `dotnet ef migrations script --idempotent` (como SEG).
- **Sin `\connect`** dentro del script (lo tenía Almacén): la base se elige al ejecutarlo.
- **Roles de base** (`<modulo>_lector`, `<modulo>_escritor`) creados por un script aparte, no por las migraciones.
- **Datos de prueba** en un script separado (`*_datos_prueba.sql`), nunca mezclados con el esquema.
- **Pruebas** contra una base exclusiva que se crea y se borra (patrón `BaseDatosPruebas.cs` de QX y `hospital_seguridad_*_test` de SEG).

---

## 5. Estándar de contratos: request y response

### 5.1 Request

| Parte | Regla |
|---|---|
| Rutas | `/api/<recurso>` en minúsculas con guiones (`/api/solicitudes-cirugia`). Las rutas para otros módulos van versionadas: `/api/externa/v1/...` (patrón de QX) |
| Params | Identificadores tipados (`{uuid:guid}`, `{folio}` con formato validado). Nunca `id` interno |
| Query | Filtros opcionales con lista blanca de valores; paginación `pagina` (≥ 1) y `tamanoPagina` (1 a 200); fechas ISO 8601 |
| Body | JSON `camelCase`, `Content-Type: application/json`. Un tipo de request por endpoint (record o clase), validado con FluentValidation o DataAnnotations. No se aceptan campos que el servidor debe calcular (responsable, IP, módulo de origen): se toman del token (patrón de `BitacoraExternaController`, que descarta la `ip` enviada) |
| Headers | `Authorization: Bearer <token>` (obligatorio salvo `/salud` y el login). `Content-Type`. Opcional `X-Correlation-Id` para trazabilidad |
| Tamaños | Límite global de cuerpo (256 KB en SEG) y `[RequestSizeLimit]` por endpoint cuando el caso lo requiera (32 KB en `POST /api/bitacora/actividades`) |
| Idempotencia | Las altas que pueden reintentarse llevan una clave de origen (`claveOrigen`, como QX): el mismo reintento devuelve el mismo folio |

### 5.2 Response

**Éxito:**

```json
{ "data": { "uuid": "01a26e13-...", "nombre": "Sala 1" } }
```

```json
{ "data": [ { "...": "..." } ], "meta": { "pagina": 1, "tamanoPagina": 50, "total": 132 } }
```

**Error (CONTRATO-HOSPITAL v0.2, igual en SEG, QX y FAR):**

```json
{ "errors": [ { "code": "SOLICITUD_INVALIDA", "title": "Bad Request", "detail": "tamanoPagina debe estar entre 1 y 200.", "status": 400 } ] }
```

| Código | Cuándo | `code` sugerido |
|---|---|---|
| 200 / 201 / 204 | Éxito / alta / sin contenido | — |
| 400 | Formato o validación | `SOLICITUD_INVALIDA` (o uno específico: `ACCION_INVALIDA`, `CAMPO_DEMASIADO_LARGO`) |
| 401 | Sin token, firma, emisor o audiencia inválidos, token vencido | `TOKEN_INVALIDO` / `TOKEN_REQUERIDO` |
| 403 | Token válido sin el rol o el módulo requerido; red no permitida | `ACCESO_DENEGADO` / `SIN_PERMISO` / `RED_NO_PERMITIDA` |
| 404 | No existe o no es visible para el usuario | `NO_ENCONTRADO` |
| 409 | Conflicto de estado (duplicado, transición inválida) | `CONFLICTO` |
| 413 | Cuerpo demasiado grande | — (lo responde Kestrel) |
| 415 | `Content-Type` no admitido | — |
| 429 | Límite de peticiones; con `Retry-After` | `DEMASIADAS_PETICIONES` |
| 500 | Error no controlado: nunca expone el detalle; da una referencia | `ERROR_INTERNO` |
| 503 | Dependencia no disponible (BD, otro módulo) | `<DEPENDENCIA>_NO_DISPONIBLE` |

Trabajo Social, Almacén y Farmacia acordaron con QX un formato anterior, `{ "errors": [ "texto" ] }`. Los módulos nuevos usan el formato v0.2 de arriba.

---

## 6. Estándar de JWT y SSO

### 6.1 Validación en cada módulo (.NET)

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.Authority = builder.Configuration["Seguridad:Url"];            // http://localhost:5089 en local
    o.Audience = "hospital-api";
    o.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
    o.MapInboundClaims = false;                                       // conserva sub, rol, modulo, personalUuid
    o.TokenValidationParameters.ValidIssuer = "hospital-seguridad";
    o.TokenValidationParameters.ValidAlgorithms = ["RS256"];          // rechaza HS256 y none
    o.TokenValidationParameters.RoleClaimType = "rol";
    o.TokenValidationParameters.NameClaimType = "sub";
    o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
});

builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())   // todo exige token
    .AddPolicy("Personal", p => p.RequireRole("QX_JEFE", "QX_CIRUJANO").RequireClaim("personalUuid"))
    .AddPolicy("ServicioDeAlmacen", p => p.RequireRole("SERVICIO").RequireClaim("modulo", "ALM"));
```

**Reglas:**
1. **Un solo esquema JWT**, el de SEG. Nada de un segundo esquema HS256 "por si acaso" ni de un modo sin token activable por configuración.
2. **Política por defecto** que exige un usuario autenticado; `[AllowAnonymous]` solo en `/salud`.
3. **Autorización por los roles del propio módulo** (`QX_*`), nunca por el primer rol de la lista.
4. **Acceso entre módulos** solo con `rol = SERVICIO` **y** el claim `modulo` permitido para esa ruta.
5. **Responsable**: el `personalUuid` del token, nunca uno enviado en el cuerpo.
6. **Errores 401 y 403** con el formato de la sección 5.2 (eventos `OnChallenge` y `OnForbidden`).

### 6.2 Tokens de servicio

1. SEG registra la aplicación (`scripts/registrar-aplicacion.ps1`) y entrega el `client_secret` por enlace de un solo uso.
2. El módulo lo guarda en una variable de entorno (`Seguridad__ClientSecret`).
3. Pide `POST /connect/token` con `grant_type=client_credentials` y autenticación Basic, guarda el token y lo renueva antes de que venza (patrón `TokensDeServicio` de QX).

### 6.3 SSO (aplicaciones web)

- OpenID Connect **Authorization Code + PKCE S256**, `response_type=code`, `scope=openid`, `state` y `nonce` aleatorios.
- `redirect_uri` exacta y registrada en SEG (`<web>/signin-oidc`, `<web>/signout-callback-oidc`).
- El canje del código se hace **desde el backend** (aplicación `CONFIDENCIAL`). **El token nunca viaja en la URL** ni se guarda en `localStorage`.
- La sesión local del módulo es una cookie `HttpOnly`, `SameSite=Lax` y `Secure` con HTTPS, con antiforgery en los formularios (Razor Pages lo trae activo).
- Al cerrar sesión se llama a `GET /connect/logout` para cerrar también la sesión central.
- Referencias ya implementadas: `Quirofano.Web/DependencyContainer.cs`, `Farmacia.Web/Seguridad/SsoAuthentication.cs`, `Urgencias.Web/Seguridad/SsoSeguridadExtensions.cs` y `scripts/probar-sso.ps1` de SEG.

### 6.4 Configuración local reproducible

| Variable | Valor local |
|---|---|
| `Seguridad__Url` | `http://localhost:5089/` |
| `Seguridad__RequiereHttps` (o el equivalente) | `false` solo en local o en la red de pruebas |
| `Seguridad__ClientId` | El `client_id` registrado (`qx-web`, `alm`, …) |
| `Seguridad__ClientSecret` | Desde `secretos\cliente-<id>.txt`, entregado por enlace de un solo uso |
| `ConnectionStrings__*` | Por variable de entorno; nunca en `appsettings.json` |
| `ASPNETCORE_ENVIRONMENT` | `Development` |

---

## 7. Checklist para completar un módulo

1. **Quitar cualquier emisor propio.** Borrar los endpoints de login o token propios, las tablas de cuentas y las llaves HS256 (como hizo QX en `023_estandar_seguridad.sql`).
2. **Configurar JwtBearer** como en la sección 6.1: `Authority`, `RS256`, `MapInboundClaims = false` y `ClockSkew` de 30 s.
3. **Política por defecto** que exige autenticación y políticas por rol con los roles exactos de la sección 7 del contrato.
4. **Registrar la aplicación en SEG** y configurar el `client_secret` por variable de entorno.
5. **Formato de respuestas y errores** de la sección 5: `InvalidModelStateResponseFactory`, `UseExceptionHandler` sin detalle hacia el cliente y eventos 401/403.
6. **Librería de protección** de SEG. Copiar o referenciar `src/TAIH.Seguridad.SecurityLibrary` (sección 4 de `INTEGRACION_SEGURIDAD.md`):
   ```csharp
   builder.Services.AddTaihProteccion(builder.Configuration);
   // ...
   app.UseTaihProteccion();      // antes de UseAuthentication
   app.UseAuthentication();
   app.UseAuthorization();
   ```
   ```json
   "Seguridad": { "Proteccion": { "PeticionesPorMinutoPorIp": 300, "TamanoMaximoCuerpoBytes": 262144, "RutasApi": ["/api"] } }
   ```
   Con eso quedan activos al arrancar: cabeceras (CSP, nosniff, X-Frame-Options), rate limit global por IP, límite de cuerpo, tiempo máximo de cabeceras, sin cabecera `Server` y CORS cerrado.
7. **Base de datos** según la sección 4: `id` interno + `uuid` público, referencias externas por UUID, scripts numerados e idempotentes.
8. **Validación de entrada** en cada request: tipos (`Guid`, `DateOnly`, `enum`), longitudes máximas y listas blancas; consultas siempre con parámetros (Dapper `@param` o LINQ; `FromSql` interpolado sí parametriza, `FromSqlRaw` con concatenación no).
9. **Frontend:** sin `innerHTML` ni `Html.Raw` con datos del usuario (usar `textContent`, o Razor, que codifica por defecto); CSP sin `unsafe-inline`; antiforgery en los formularios con cookie.
10. **Bitácora:** enviar las actividades relevantes a `POST /api/bitacora/actividades` de SEG con el token de servicio, o exponer una bitácora consultable como QX.
11. **Swagger y endpoints de demostración** solo en `Development`.
12. **Pasar la prueba de ataques** de la sección 8 con 0 FALLO.

---

## 8. Arranque local y comprobación de ataques

### 8.1 Levantar SEG

```powershell
cd "C:\Users\diego\Desktop\modulo seguridad\TAIH_Seguridad"
.\scripts\aplicar-migraciones-local.ps1      # solo la primera vez
.\scripts\ejecutar-api-local.ps1             # pide la contraseña de PostgreSQL; crea el admin si la base está vacía
.\scripts\crear-roles.ps1                    # en otra ventana: los 40 roles (idempotente)
```

Comprobación: `GET http://localhost:5089/api/health` → 200 y `GET http://localhost:5089/.well-known/jwks.json` → una llave RS256 con su `kid`.

### 8.2 Levantar el módulo (ejemplo con Quirófano)

```powershell
# Base temporal con los 24 scripts de database/scripts (PostgreSQL 18, por uuidv7())
$env:PGPASSWORD = Read-Host "Contraseña de postgres" -MaskInput
psql -h localhost -U postgres -d postgres -c "CREATE DATABASE quirofano_prueba_seg"
Get-ChildItem "C:\Users\diego\Desktop\Modulos\TAIH_Quirofano-develop\database\scripts\*.sql" | Sort-Object Name |
    ForEach-Object { psql -h localhost -U postgres -d quirofano_prueba_seg -v ON_ERROR_STOP=1 -q -f $_.FullName }

# Configuración por variables de entorno (nada en appsettings)
$env:ConnectionStrings__Escritura = "Host=localhost;Database=quirofano_prueba_seg;Username=postgres;Password=$env:PGPASSWORD"
$env:ConnectionStrings__Lectura   = $env:ConnectionStrings__Escritura
$env:Seguridad__Url = "http://localhost:5089/"; $env:Seguridad__RequiereHttps = "false"
$env:Seguridad__ClientSecret = "<secreto de qx-web, o un valor de relleno si no llamará a otros módulos>"
foreach ($m in "Expediente","TrabajoSocial","BancoSangre","Farmacia","Almacen","Piso","Imagenologia") { Set-Item "Env:Modulos__${m}__Url" "http://localhost:59999/" }
Remove-Item Env:PGPASSWORD
dotnet run --project "C:\Users\diego\Desktop\Modulos\TAIH_Quirofano-develop\Quirofano.Api" --launch-profile http   # :5107
```

Quirófano valida al arrancar (`ValidateOnStart`) que `Seguridad:Url`, `Seguridad:ClientSecret` y las URLs de los módulos existan. Si falta alguna, no arranca y dice cuál es.

### 8.3 Ejecutar la prueba de ataques

`scripts/probar-ataques-local.ps1` (en SEG) no crea usuarios, roles ni aplicaciones. Pide la contraseña del `SEG_ADMIN` y, si existe `secretos\cliente-seg-prueba.txt`, también prueba el token de servicio.

```powershell
# Solo SEG
.\scripts\probar-ataques-local.ps1

# SEG + Quirófano
.\scripts\probar-ataques-local.ps1 -UrlModulo http://localhost:5107 `
    -RutaPersona /api/interna/bitacora `
    -RutaServicio "/api/externa/v1/bitacora-accesos?desde=2026-12-01T00:00:00&hasta=2026-12-31T23:59:59" `
    -RutaInyeccion "/api/externa/v1/bitacora-accesos?desde=%27%20OR%20%271%27%3D%271&hasta=2026-12-31T23:59:59"
```

Para otro módulo se cambian `-UrlModulo`, `-RutaPersona` (una ruta que exija un rol de persona del módulo), `-RutaServicio` (una que acepte el token de servicio de SEG, si existe) y `-RutaInyeccion`.

**Qué prueba:**

| Categoría | Ataque | Esperado |
|---|---|---|
| SQLi | Login con `' OR '1'='1' --` y `DROP TABLE` en el usuario / en la contraseña | 400 (formato) / 401 |
| SQLi | `accion=LOGIN' OR '1'='1`, `usuarioId=1 OR 1=1`, `modulo=SEG'; DELETE ...` | 400 (validación) |
| SQLi | `actor=x' OR '1'='1` (texto libre, va como parámetro) | 200 con `total = 0`; la tabla sigue intacta |
| SQLi | Módulo: inyección en `desde` | 400 |
| XSS | CSP, `nosniff`, `X-Frame-Options`, sin `Server`; `<script>` en el login no se refleja | presentes / 400 sin reflejo |
| CSRF | Formulario `x-www-form-urlencoded` desde otro origen a `/api/auth/sesion` | 415 |
| CSRF | Preflight CORS desde otro origen a `/api/auth/*` y `/connect/token` | sin `Access-Control-Allow-Origin` |
| CSRF | Cookie de sesión central | `HttpOnly; SameSite=Lax` |
| CSRF | La cookie sola en `/api/auth/me` | 401 (la API exige Bearer) |
| DoS | Cuerpo de 300 KB | 413 |
| DoS | 15 logins seguidos desde la misma IP | 429 + `Retry-After` |
| DoS | Ráfaga de 120 peticiones al módulo con el mismo token | 429 |
| JWT | Sin token, basura, `alg=none`, carga alterada, otra llave RSA, HS256 con llave adivinada, otro emisor, vencido con firma válida, otra audiencia | 401 en SEG y en el módulo |
| AUTHZ | Token de servicio en `/api/bitacora` y `/api/usuarios` de SEG | 403 |
| AUTHZ | `SEG_ADMIN` en una ruta de personas de QX (acceso entre módulos) | 403 |
| AUTHZ | Token de servicio en una ruta de personas del módulo | 403 |
| AUTHZ | Token de servicio de SEG en `bitacora-accesos` de QX (control) | 200 |

### 8.4 Resultados obtenidos

Ejecución del 13 de diciembre de 2026: SEG en `:5089` (base `hospital_seguridad`) y Quirófano en `:5107` (base temporal `quirofano_prueba_seg` con los 24 scripts), ambos en `Development`, con el token de servicio de `seg-prueba` (`modulo = SEG`).

**Resultado: 46 OK, 3 FALLO, 4 AVISO.** Después del análisis, 2 de los 3 FALLO resultaron ser expectativas mal planteadas en el script (ya corregidas) y 1 es un defecto real de SEG.

| Categoría | SEG | Quirófano |
|---|---|---|
| **SQLi** | ✅ Login con `' OR '1'='1` y `DROP TABLE` en el usuario → **400** (el formato del usuario se valida antes de llegar a la base; el script esperaba 401 y se corrigió). ✅ `accion`, `usuarioId` y `modulo` con inyección → 400. ✅ `actor=x' OR '1'='1` → 200 con `total = 0`. ✅ La bitácora siguió intacta (`total = 3`). En el log, EF Core envía todo como parámetro (`WHERE u.nombre_usuario = @username`) | ✅ `desde=' OR '1'='1` → 400. ✅ El endpoint siguió respondiendo 200 |
| **XSS** | ✅ CSP `default-src 'none'` en la API y `script-src 'self'` sin `unsafe-inline` en el login. ✅ `nosniff`, `X-Frame-Options: DENY`, sin `Server`. ✅ `<script>` en el usuario → 400 y no se refleja | ⚠️ AVISO: la API no envía `X-Content-Type-Options`, `Content-Security-Policy` ni `X-Frame-Options`, y sí envía `Server: Kestrel` (ajustes QX-1 y QX-4) |
| **CSRF** | ✅ Formulario `x-www-form-urlencoded` desde otro origen → 415. ✅ Preflight desde otro origen en `/api/auth/*` y `/connect/token` → sin `Access-Control-Allow-Origin`. ✅ Cookie `taih_seg_sesion`: `path=/; samesite=lax; httponly`. ✅ La cookie sola en `/api/auth/me` → 401 | — (la API solo acepta Bearer) |
| **DoS** | ✅ 15 logins seguidos → 429 desde el 5.º intento del minuto, con `Retry-After: 60`. ❌ **Cuerpo de 300 KB → 500 en lugar de 413** (hallazgo H15) | ✅ Ráfaga de 120 peticiones con el mismo token → 429 en la petición 97 (límite de 100 por minuto por usuario, contando las anteriores) |
| **JWT** | ✅ 401 para: sin token, basura, `alg=none`, carga alterada, otra llave RSA, HS256 con llave adivinada, otro emisor, vencido con firma válida y otra audiencia con firma válida. ✅ Control válido → 200 | ✅ 401 en los mismos 9 casos |
| **AUTHZ** | ✅ Token de servicio en `/api/bitacora` y `/api/usuarios` → 403 | ✅ `SEG_ADMIN` en `/api/interna/bitacora` → 403 (acceso entre módulos bloqueado). ✅ Token de servicio en una ruta de personas → 403. ✅ Token de servicio de SEG en `bitacora-accesos` → 200 |

**Conclusión:** al arrancar en local, los bloqueos de inyección SQL, CSRF, JWT y autorización se activan sin configuración adicional en SEG y en Quirófano. Quirófano solo necesita las cabeceras de seguridad y ocultar la cabecera `Server` (ajustes QX-1 y QX-4). El 500 ante un cuerpo demasiado grande (H15) ya se corrigió en SEG: está cubierto por pruebas unitarias y el log de SEG reiniciado ya lo muestra como 413.

> **Correr la prueba dos veces seguidas:** el login admite 10 POST por minuto por IP y la prueba usa varios. Si se repite antes de un minuto, el script espera lo que indica `Retry-After` y reintenta, en lugar de reportar un FALLO.

### 8.5 Pruebas automatizadas que ya existen

| Repositorio | Comando | Cubre |
|---|---|---|
| SEG | `dotnet test tests/TAIH.Seguridad.UnitTests` | Validación, CQRS, login, bitácora |
| SEG | `dotnet test tests/TAIH.Seguridad.IntegrationTests` (necesita PostgreSQL) | Login, JWT, SSO, 401/403, bitácora |
| QX | `$env:QX_PRUEBAS_CONEXION=...; dotnet test` | `SeguridadTokenTest` (token según el contrato, 401 sin endpoint, varios módulos, 403 sin `personalUuid`), bitácora de accesos, controladores |

### 8.6 Ataque DoS con JMeter

`probar-ataques-local.ps1` solo comprueba que los límites se activan (decenas de peticiones). Para el ataque de denegación de servicio con carga real se usa Apache JMeter:

| Archivo | Contenido |
|---|---|
| `pruebas-carga/seg-ataque-dos.jmx` | Plan de JMeter 5.6 (también se puede abrir en la interfaz gráfica para revisarlo) |
| `scripts/probar-carga-jmeter.ps1` | Lo ejecuta en modo consola, genera el reporte HTML y resume el resultado |
| `pruebas-carga/resultados/<fecha>/` | `resultados.jtl` y `reporte/index.html` (ignorados por git) |

**Escenarios** (2, 3 y 4 corren al mismo tiempo):

| # | Escenario | Por defecto | Esperado |
|---|---|---|---|
| 1 | Payload de ~264 KB al login | 5 peticiones al inicio | 413 |
| 2 | Fuerza bruta: `POST /api/auth/login` con usuarios inexistentes | 200 hilos sin pausa, 120 s | 401 y luego 429; ninguna cuenta real bloqueada |
| 3 | Inundación: `GET /api/health` en bucle | 300 hilos sin pausa, 120 s | 200 y luego 429 |
| 4 | Usuarios legítimos con token (`GET /api/auth/me`, cada 2 s) | 20 hilos, 120 s | 200, o 429 porque comparten la IP del atacante |
| 5 | Salud 65 s después del ataque | 1 petición | 200: SEG sigue en pie |

En ningún escenario se acepta un **5xx**. El script termina con código 1 si aparece alguno, si falta el 429 en la fuerza bruta o en la inundación, si no hay 413 o si `/api/health` no responde al final.

**Cómo correrlo:**

1. Descargar Apache JMeter 5.6 (binario `.zip`) de https://jmeter.apache.org/download_jmeter.cgi y descomprimirlo, por ejemplo en `C:\apache-jmeter-5.6.3`. Necesita Java 8 o posterior.
2. Levantar SEG local (`scripts\ejecutar-api-local.ps1`).
3. Ejecutar:
   ```powershell
   .\scripts\probar-carga-jmeter.ps1                                   # 200 + 300 + 20 hilos, 2 min
   .\scripts\probar-carga-jmeter.ps1 -HilosLogin 500 -HilosInundacion 1000 -DuracionSegundos 300 -JMeterHome C:\apache-jmeter-5.6.3
   ```
4. Revisar la tabla por escenario (códigos y p95) y el reporte HTML.

**Resultado del 13 de diciembre de 2026** (JMeter 5.6.3, valores por defecto, SEG local; reporte en `pruebas-carga/resultados/20261213-135637/`):

| Escenario | Peticiones | Códigos | p95 |
|---|---|---|---|
| Inundación `GET /api/health` | 383,586 | 200 = 384 · 429 = 383,202 | 120 ms |
| Fuerza bruta al login | 255,841 | 401 = 15 · 429 = 255,826 | 120 ms |
| Payload de 264 KB | 5 | 413 = 4 · sin respuesta = 1 (Kestrel corta la conexión mientras el cliente sigue enviando) | 96 ms |
| Usuarios legítimos con token | 1,091 | 429 = 1,091 (comparten la IP del atacante) | 155 ms |
| Salud después del ataque | 1 | 200 | 5 ms |

Total: **640,524 peticiones en 190 s**, con picos de ~5,800 por segundo; tiempo medio de 89 ms y máximo de 1.7 s; **0 respuestas 5xx**. De 255,841 intentos de login, solo 15 llegaron a validar credenciales (10 por minuto) y SEG siguió en pie al terminar.

**Cómo interpretar el resultado:**
- Todo el tráfico sale de **una sola IP**, así que la mayoría de las respuestas serán **429**: eso demuestra que la defensa funciona (SEG limita a 300 peticiones por minuto por IP y a 10 logins por minuto). No mide la capacidad con miles de usuarios distintos.
- Las respuestas "sin respuesta" (conexión rechazada o tiempo agotado) indican saturación, normalmente del propio equipo que corre JMeter.
- Una sola PC con 4 núcleos llega a unos cientos o pocos miles de hilos. Para más carga, JMeter tiene modo distribuido (varias PCs controladas desde una).
- **Nunca** se corre contra el ambiente compartido en red: deja a los demás módulos sin servicio durante la prueba.
- Un DDoS real (decenas de miles de clientes) se frena antes de la aplicación: firewall, proxy inverso o un servicio anti-DDoS. Lo que la API garantiza es no caerse: 429, 413 y corte de conexiones lentas.
- ⚠️ Al poner SEG detrás de un proxy inverso hay que configurar `Seguridad:Proteccion:ProxiesConfiables` con la IP del proxy. Sin eso, todas las peticiones llegan con la IP del proxy y los 10 logins por minuto se vuelven un solo cupo para todo el hospital (hallazgo H16, ya resuelto en la librería).

---

## 9. Hallazgos por módulo y cómo corregirlos

Ordenados por gravedad. Ningún cambio se aplicó en los módulos: son recomendaciones para cada equipo.

| # | Módulo | Hallazgo | Riesgo | Corrección |
|---|---|---|---|---|
| H1 | **HOS** | `Autenticacion:Habilitada = false` en `appsettings.json`: con ese valor **todos entran sin token** (`ManejadorSinToken`) | Crítico: la API queda abierta al arrancar en local | Quitar el modo sin token, o permitirlo solo con `IsDevelopment()` **y** una bandera explícita; poner `Habilitada: true`, `Modo: Jwks` y `UrlJwks: http://localhost:5089/.well-known/jwks.json` (o `Authority`) |
| H2 | **HOS** | `Modulos:Seguridad:UrlBase = http://localhost:5108` y `Modo: Simulado` | No se conecta a SEG (5089) | Cambiar a `http://localhost:5089` y `Modo` real |
| H3 | **CE** | Emite sus propios tokens HS256 (`POST /api/auth/token`, tabla `usuarios`) con `iss = hospital-seguridad` y valida con `SymmetricSecurityKey` | Alto: suplanta al emisor de SEG; no acepta los tokens reales de SEG; contraseñas fuera de SEG | Seguir el paso 1 del checklist: borrar el emisor propio y validar con `Authority` + RS256 |
| H4 | **FAR** | El esquema por defecto (`Hospital`) valida HS256 con llave común; el de SEG solo se usa si `Modulos:Seguridad:Modo = Http` y el token es RS256 | Alto si la llave común se filtra o queda la de ejemplo | Dejar un solo esquema RS256 contra SEG; borrar `JwtOptions.ObtenerLlaveEfectiva` |
| H5 | **URG** | `Authority` y `SigningKey` son opcionales; no se fuerza `ValidAlgorithms` | Medio: con `SigningKey` configurada acepta HS256 | Exigir `Authority`, forzar RS256 y quitar `SigningKey` |
| H6 | **HOS** | Modo `Simetrica` (HS256 con llave común) | Medio | Quitarlo |
| H7 | **ALM** | `AccesoLocal` emite tokens HS256 de dos horas (solo en Development y con `AccesoLocal:Habilitado`) | Bajo (solo local), pero es un segundo emisor | Sustituirlo por usuarios de prueba en SEG local (`crear-roles.ps1` + `POST /api/usuarios`) |
| H8 | ALM, TS, HOS, BS, URG | No se encontró `SetFallbackPolicy`: cada endpoint depende de su propio `[Authorize]` o `RequireAuthorization()`, y uno que lo olvide queda público | Medio | `SetFallbackPolicy(RequireAuthenticatedUser)` |
| H9 | ALM, TS, HOS, FAR, EXP | Sin rate limit | Medio (DoS y fuerza bruta) | `AddTaihProteccion` (checklist, paso 6) |
| H10 | QX (API), ALM, TS, HOS, BS, CE (API), FAR (API) | Sin cabeceras CSP/`nosniff` en la API | Bajo en una API JSON; alto en las páginas | `UseTaihProteccion` |
| H11 | Todos salvo IMG, URG y BS | Sin límite de cuerpo propio (30 MB de Kestrel) | Medio | `TamanoMaximoCuerpoBytes` |
| H12 | FAR, IMG (frontend) | Uso de `innerHTML` en JS | Depende de los datos | Usar `textContent` o escapar; CSP con `require-trusted-types-for 'script'` |
| H13 | **EXP** | Solo la plantilla: sin autenticación ni base | — | Implementar el checklist completo tomando QX como referencia |
| H14 | **QX** | Ajustes QX-1 a QX-5 (sección 3.2); la prueba en vivo confirmó QX-1 y QX-4 | Bajo | Ver la tabla de la sección 3.2 |
| H15 | **SEG** | Un cuerpo mayor de 256 KB lanza `BadHttpRequestException` (413) al leerlo, y `ErroresNoControlados` lo convierte en **500 `ERROR_INTERNO`** y lo registra como error (verificado en el log) | Bajo: la petición sí se rechaza, pero el código es incorrecto y ensucia el log de errores, lo que dificulta detectar un ataque real | ✅ **Corregido:** `ErroresNoControlados.ManejarAsync` responde el `StatusCode` de `BadHttpRequestException` (413 → `SOLICITUD_DEMASIADO_GRANDE`) y lo registra como advertencia; `Program.cs` ya no lo registra como error. Pruebas en `tests/TAIH.Seguridad.UnitTests/ErroresNoControladosTests.cs` (413, 400 y que el 500 real no filtre detalles). Confirmado en vivo: con SEG reiniciado, el log registra `warn: Petición rechazada al leerla (413) en POST /api/auth/login` en lugar del error |
| H16 | **SEG** | No se usaba `UseForwardedHeaders`: los límites por IP (`TaihProteccion.ClaveIp`), el `FiltroRed` y la bitácora tomaban `RemoteIpAddress` | Alto en cuanto haya proxy inverso (HTTPS pendiente): todos compartirían la IP del proxy, 10 logins fallidos de cualquiera bloquearían el login de todos durante un minuto, y `RedesPermitidas` dejaría de filtrar | ✅ **Corregido en `TAIH.Seguridad.SecurityLibrary`:** opción `Seguridad:Proteccion:ProxiesConfiables` (IP o CIDR; no admite `/0`). Con ella, `UseTaihProteccion()` llama a `UseForwardedHeaders()` antes que todo, confía solo en esos proxies y toma un solo salto de `X-Forwarded-For`. Vacía (como en local), las cabeceras se ignoran y nadie puede falsificar su IP. 9 pruebas en `ProteccionTests.cs`. Al montar el proxy: `Seguridad__Proteccion__ProxiesConfiables__0=<IP del proxy>`. Los módulos que usan la librería lo heredan |

---

## 10. Decisiones pendientes

| Tema | Propuesta | Impacto |
|---|---|---|
| Tabla `seguridad.modulo` y `GET /api/modulos` | Sección 4.2 | Cambia SEG (entidad, DbContext, migración y controlador). No rompe los tokens ni los roles actuales |
| UUID fijos de los 11 módulos | Sección 4.2 | Los módulos los guardan en su configuración |
| Singular o plural en las tablas | Singular para módulos nuevos | Los módulos existentes no migran |
| Permisos en el token | Sigue en pausa por decisión del equipo (SEG solo maneja roles); ALM resuelve permisos por rol de su lado | — |
| HTTPS en el ambiente compartido | Proxy inverso con certificado | Activa `Secure` en las cookies y `RequireHttpsMetadata` |
| Publicar la llave anterior en el JWKS durante la rotación | Ya planeado (sección 3.5 del contrato) | Evita cortar sesiones al rotar la llave |
