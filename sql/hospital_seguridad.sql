-- Ejecutar desde pgAdmin Query Tool conectado a la base existente hospital_seguridad.
-- Aplica idempotentemente la migracion EF Core inicial del esquema seguridad.
CREATE TABLE IF NOT EXISTS "__EFMigrationsHistory" (
    "MigrationId" character varying(150) NOT NULL,
    "ProductVersion" character varying(32) NOT NULL,
    CONSTRAINT "PK___EFMigrationsHistory" PRIMARY KEY ("MigrationId")
);

START TRANSACTION;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
        IF NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname = 'seguridad') THEN
            CREATE SCHEMA seguridad;
        END IF;
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE TABLE seguridad.rol (
        id uuid NOT NULL,
        modulo character varying(10) NOT NULL,
        codigo character varying(50) NOT NULL,
        nombre character varying(100) NOT NULL,
        CONSTRAINT "PK_rol" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE TABLE seguridad.usuario (
        id uuid NOT NULL,
        personal_uuid uuid NOT NULL,
        nombre_usuario character varying(100) NOT NULL,
        password_hash character varying(256) NOT NULL,
        activo boolean NOT NULL,
        creado_utc timestamp with time zone NOT NULL,
        CONSTRAINT "PK_usuario" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE TABLE seguridad.usuario_rol (
        usuario_id uuid NOT NULL,
        rol_id uuid NOT NULL,
        asignado_utc timestamp with time zone NOT NULL,
        CONSTRAINT "PK_usuario_rol" PRIMARY KEY (usuario_id, rol_id),
        CONSTRAINT "FK_usuario_rol_rol_rol_id" FOREIGN KEY (rol_id) REFERENCES seguridad.rol (id) ON DELETE RESTRICT,
        CONSTRAINT "FK_usuario_rol_usuario_usuario_id" FOREIGN KEY (usuario_id) REFERENCES seguridad.usuario (id) ON DELETE CASCADE
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE UNIQUE INDEX "IX_rol_modulo_codigo" ON seguridad.rol (modulo, codigo);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE UNIQUE INDEX "IX_usuario_nombre_usuario" ON seguridad.usuario (nombre_usuario);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE UNIQUE INDEX "IX_usuario_personal_uuid" ON seguridad.usuario (personal_uuid);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    CREATE INDEX "IX_usuario_rol_rol_id" ON seguridad.usuario_rol (rol_id);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261209224927_InitialAuthentication') THEN
    INSERT INTO "__EFMigrationsHistory" ("MigrationId", "ProductVersion")
    VALUES ('20261209224927_InitialAuthentication', '10.0.16');
    END IF;
END $EF$;
COMMIT;

