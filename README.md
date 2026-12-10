# TAIH.Seguridad

API ASP.NET Core del módulo de Seguridad Informática. El login humano es `POST /api/auth/login`; el proyecto no incluye interfaz web ni realiza redirecciones de navegador. La API devuelve el token y los módulos/roles permitidos.

## Proyectos

- `src/TAIH.Seguridad.Domain`: entidades.
- `src/TAIH.Seguridad.Application`: casos de uso CQRS, validadores e interfaces.
- `src/TAIH.Seguridad.Infrastructure`: PostgreSQL, EF Core, repositorios y migraciones.
- `src/TAIH.Seguridad.Api`: endpoints, autenticación JWT y Bootstrap Admin.
- `src/TAIH.Seguridad.WebJobs`: worker.
- `tests/TAIH.Seguridad.UnitTests`: pruebas unitarias y validación del modelo EF sin conexión.
- `tests/TAIH.Seguridad.IntegrationTests`: pruebas PostgreSQL aisladas a base `_test`.

## Esquema

El esquema PostgreSQL es `seguridad` dentro de la base `hospital_seguridad`. [scripts/hospital_seguridad_migrations.sql](scripts/hospital_seguridad_migrations.sql) fue generado por EF Core con migraciones idempotentes. Crea el esquema y sus tablas en una base vacía existente, y omite migraciones ya registradas en `__EFMigrationsHistory`.

El script no crea la base ni usuarios PostgreSQL. Crea primero `hospital_seguridad` desde pgAdmin y luego aplica el script, o ejecuta `dotnet ef database update` con una cuenta DDL. Elige un solo método para aplicar las migraciones.

| Tabla | Función |
|---|---|
| `usuario` | Cuentas del personal, hash, estado y bloqueo. `personal_uuid` referencia Trabajo Social. |
| `rol` | Catálogo de roles por módulo. |
| `usuario_rol` | Asignaciones por usuario, con estado y fechas de asignación/revocación. |
| `permiso` | Catálogo de permisos por módulo. |
| `rol_permiso` | Relación entre roles y permisos. |
| `sesion_usuario` | Emisión, expiración y revocación de sesiones; no guarda el JWT. |
| `bitacora_actividad` | Actividad, actor, módulo, resultado y detalles JSONB. |
| `evento_seguridad` | Eventos recibidos e identificador externo por módulo de origen. |
| `incidente_seguridad` | Incidentes, severidad y estado. |
| `alerta_seguridad` | Alertas asociables a un incidente. |
| `hallazgo_seguridad` | Hallazgos de seguridad, por ejemplo vulnerabilidades. |
| `resultado_prueba_seguridad` | Resultados de pruebas de seguridad. |

Las tablas de sesiones, auditoría, eventos, incidentes y hallazgos son solo persistencia; sus flujos/endpoints aún no están implementados. No se agregaron refresh tokens ni Outbox/Inbox, porque no hay renovación de tokens ni consumidores definidos.

## Crear la base y aplicar migraciones

En pgAdmin, crea `hospital_seguridad` desde **Databases > Create > Database**. Alternativamente, desde Query Tool conectado a la base `postgres`, ejecuta:

```sql
CREATE DATABASE hospital_seguridad;
```

Después, elige una de estas opciones.

### EF Core CLI

Abre PowerShell en la raíz del repositorio. Usa una cuenta de mantenimiento con permisos DDL; no guardes su contraseña en archivos versionados.

```powershell
$env:ConnectionStrings__Seguridad = "Host=localhost;Port=5432;Database=hospital_seguridad;Username=<usuario_mantenimiento>;Password=<contraseña>"
dotnet ef database update --project src/TAIH.Seguridad.Infrastructure/TAIH.Seguridad.Infrastructure.csproj --startup-project src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj
```

Luego retira la cadena temporal y configura el usuario de runtime:

```powershell
Remove-Item Env:ConnectionStrings__Seguridad
$env:ConnectionStrings__Seguridad = "Host=localhost;Port=5432;Database=hospital_seguridad;Username=<usuario_runtime>;Password=<contraseña>"
```

### SQL generado por EF Core

En pgAdmin, conéctate a `hospital_seguridad`, abre **Tools > Query Tool**, carga `scripts/hospital_seguridad_migrations.sql` y ejecútalo con una cuenta que pueda crear el esquema y las tablas. El script no contiene contraseñas ni llaves y puede repetirse porque registra y comprueba las migraciones aplicadas.

La API solo se conecta a la base configurada; no crea bases ni aplica migraciones al iniciar.

## Configurar y ejecutar la API

En PowerShell, configura la conexión de runtime. Sustituye host, puerto, usuario y contraseña:

```powershell
$env:ConnectionStrings__Seguridad = "Host=localhost;Port=5432;Database=hospital_seguridad;Username=<usuario_runtime>;Password=<contraseña>"
```

Genera una llave aleatoria JWT de 64 bytes y codifícala en Base64:

```powershell
$jwtBytes = [Security.Cryptography.RandomNumberGenerator]::GetBytes(64)
$env:Jwt__SigningKey = [Convert]::ToBase64String($jwtBytes)
$env:Jwt__Issuer = "hospital-seguridad"
$env:Jwt__Audience = "hospital-api"
$env:Jwt__ExpiresInSeconds = "3600"
```

Guarda la llave en un almacén de secretos y reutiliza los mismos bytes en los módulos consumidores. No generes una llave distinta por servicio ni la guardes en Git.

## Administrador inicial (Bootstrap Admin)

Si la tabla `usuario` está vacía, el primer arranque requiere estas variables temporales:

- `BootstrapAdmin__NombreUsuario`: nombre de la cuenta.
- `BootstrapAdmin__PersonalUuid`: UUID real y válido del trabajador correspondiente en Trabajo Social; no uses un UUID inventado.
- `BootstrapAdmin__Password`: contraseña de al menos 12 caracteres.

Genera una contraseña aleatoria y asígnala al proceso:

```powershell
$bootstrapPassword = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:BootstrapAdmin__NombreUsuario = "admin.seg"
$env:BootstrapAdmin__PersonalUuid = "<UUID-real-del-trabajador-en-Trabajo-Social>"
$env:BootstrapAdmin__Password = $bootstrapPassword
```

Guarda `$bootstrapPassword` en un gestor de contraseñas. Bootstrap usa un bloqueo transaccional de PostgreSQL y solo crea la cuenta si no existe ningún usuario; si ya hay usuarios, no los modifica ni crea otro administrador. Después del primer arranque exitoso, elimina las variables temporales:

```powershell
Remove-Item Env:BootstrapAdmin__NombreUsuario
Remove-Item Env:BootstrapAdmin__PersonalUuid
Remove-Item Env:BootstrapAdmin__Password
Remove-Variable bootstrapPassword
```

Si la base está vacía y faltan las variables, la API informa el requisito y no inicia.

Ejecuta la API:

```powershell
dotnet run --project src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj --launch-profile http
```

En Development escucha en `http://localhost:5089`. OpenAPI está disponible en `http://localhost:5089/openapi/v1.json`; no hay Swagger UI configurada.

## Probar login con Postman

Envía:

```http
POST http://localhost:5089/api/auth/login
Content-Type: application/json

{
  "nombreUsuario": "admin.seg",
  "password": "<contraseña-del-administrador>"
}
```

La respuesta exitosa incluye `data.attributes.accessToken` y `data.attributes.modulos`. Usa el token como Bearer para comprobar acceso:

```http
GET http://localhost:5089/api/modulos/SEG
Authorization: Bearer <accessToken>
```

Contraseña incorrecta: 401. Token sin acceso al módulo: 403. El login solo se considera probado contra datos reales después de iniciar la API conectada a PostgreSQL y completar una solicitud real; las pruebas unitarias no lo sustituyen.

## Pruebas y conexión aislada

Las pruebas de integración exigen una base cuyo nombre termine en `_test`. Crea `hospital_seguridad_test` separadamente y configura:

```powershell
$env:ConnectionStrings__Seguridad_Test = "Host=localhost;Port=5432;Database=hospital_seguridad_test;Username=<usuario_test>;Password=<contraseña>"
dotnet test tests/TAIH.Seguridad.IntegrationTests/TAIH.Seguridad.IntegrationTests.csproj -m:1 -nr:false
```

El fixture rechaza una base cuyo nombre no termine en `_test`. No configures la conexión oficial para pruebas. Para unitarias:

```powershell
dotnet test tests/TAIH.Seguridad.UnitTests/TAIH.Seguridad.UnitTests.csproj -m:1 -nr:false
```

## Crear futuras migraciones

Desde PowerShell en la raíz, fija una conexión de diseño a una base `_test`. El scaffolding y la generación del script no aplican cambios a la base:

```powershell
$env:ConnectionStrings__Seguridad = "Host=localhost;Port=5432;Database=hospital_seguridad_test;Username=<usuario_test>;Password=<contraseña>"
dotnet build TAIH.Seguridad.slnx --no-restore -m:1 -nr:false
dotnet ef migrations add <NombreMigracion> --project src/TAIH.Seguridad.Infrastructure/TAIH.Seguridad.Infrastructure.csproj --startup-project src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj --output-dir Persistence/Migrations --no-build
dotnet build TAIH.Seguridad.slnx --no-restore -m:1 -nr:false
dotnet ef migrations script --idempotent --project src/TAIH.Seguridad.Infrastructure/TAIH.Seguridad.Infrastructure.csproj --startup-project src/TAIH.Seguridad.Api/TAIH.Seguridad.Api.csproj --no-build --output scripts/hospital_seguridad_migrations.sql
Remove-Item Env:ConnectionStrings__Seguridad
```

Revisa siempre `Up()`/`Down()` y el SQL generado antes de aplicarlos a cualquier servidor.
