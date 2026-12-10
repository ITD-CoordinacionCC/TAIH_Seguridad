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
