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

START TRANSACTION;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    ALTER TABLE seguridad.usuario_rol ADD activo boolean NOT NULL DEFAULT TRUE;
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    ALTER TABLE seguridad.usuario_rol ADD revocado_utc timestamp with time zone;
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    ALTER TABLE seguridad.usuario ADD actualizado_utc timestamp with time zone NOT NULL DEFAULT (CURRENT_TIMESTAMP);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    ALTER TABLE seguridad.usuario ADD bloqueado_hasta_utc timestamp with time zone;
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    ALTER TABLE seguridad.usuario ADD intentos_fallidos integer NOT NULL DEFAULT 0;
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.bitacora_actividad (
        id uuid NOT NULL,
        usuario_id uuid,
        tipo_actor character varying(20) NOT NULL,
        actor_externo_id character varying(200),
        modulo_origen character varying(10) NOT NULL,
        accion character varying(120) NOT NULL,
        recurso character varying(300),
        resultado character varying(30) NOT NULL,
        fecha_utc timestamp with time zone NOT NULL,
        detalles jsonb,
        CONSTRAINT "PK_bitacora_actividad" PRIMARY KEY (id),
        CONSTRAINT "FK_bitacora_actividad_usuario_usuario_id" FOREIGN KEY (usuario_id) REFERENCES seguridad.usuario (id) ON DELETE SET NULL
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.evento_seguridad (
        id uuid NOT NULL,
        modulo_origen character varying(10) NOT NULL,
        referencia_externa character varying(200) NOT NULL,
        tipo character varying(100) NOT NULL,
        recibido_utc timestamp with time zone NOT NULL,
        estado_procesamiento character varying(30) NOT NULL,
        datos jsonb,
        CONSTRAINT "PK_evento_seguridad" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.hallazgo_seguridad (
        id uuid NOT NULL,
        tipo character varying(30) NOT NULL,
        referencia character varying(300) NOT NULL,
        titulo character varying(200) NOT NULL,
        severidad character varying(30) NOT NULL,
        estado character varying(30) NOT NULL,
        detectado_utc timestamp with time zone NOT NULL,
        resuelto_utc timestamp with time zone,
        detalles jsonb,
        CONSTRAINT "PK_hallazgo_seguridad" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.incidente_seguridad (
        id uuid NOT NULL,
        codigo character varying(80) NOT NULL,
        titulo character varying(200) NOT NULL,
        descripcion character varying(4000) NOT NULL,
        severidad character varying(30) NOT NULL,
        estado character varying(30) NOT NULL,
        detectado_utc timestamp with time zone NOT NULL,
        cerrado_utc timestamp with time zone,
        CONSTRAINT "PK_incidente_seguridad" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.permiso (
        id uuid NOT NULL,
        modulo character varying(10) NOT NULL,
        codigo character varying(80) NOT NULL,
        nombre character varying(120) NOT NULL,
        descripcion character varying(500),
        CONSTRAINT "PK_permiso" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.resultado_prueba_seguridad (
        id uuid NOT NULL,
        identificador_prueba character varying(200) NOT NULL,
        tipo character varying(50) NOT NULL,
        resultado character varying(30) NOT NULL,
        ejecutada_utc timestamp with time zone NOT NULL,
        detalles jsonb,
        CONSTRAINT "PK_resultado_prueba_seguridad" PRIMARY KEY (id)
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.sesion_usuario (
        id uuid NOT NULL,
        usuario_id uuid NOT NULL,
        emitida_utc timestamp with time zone NOT NULL,
        expira_utc timestamp with time zone NOT NULL,
        revocada_utc timestamp with time zone,
        direccion_ip character varying(64),
        agente_usuario character varying(500),
        CONSTRAINT "PK_sesion_usuario" PRIMARY KEY (id),
        CONSTRAINT "FK_sesion_usuario_usuario_usuario_id" FOREIGN KEY (usuario_id) REFERENCES seguridad.usuario (id) ON DELETE CASCADE
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.alerta_seguridad (
        id uuid NOT NULL,
        incidente_id uuid,
        codigo character varying(80) NOT NULL,
        origen character varying(100) NOT NULL,
        severidad character varying(30) NOT NULL,
        estado character varying(30) NOT NULL,
        descripcion character varying(4000) NOT NULL,
        generada_utc timestamp with time zone NOT NULL,
        atendida_utc timestamp with time zone,
        CONSTRAINT "PK_alerta_seguridad" PRIMARY KEY (id),
        CONSTRAINT "FK_alerta_seguridad_incidente_seguridad_incidente_id" FOREIGN KEY (incidente_id) REFERENCES seguridad.incidente_seguridad (id) ON DELETE SET NULL
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE TABLE seguridad.rol_permiso (
        rol_id uuid NOT NULL,
        permiso_id uuid NOT NULL,
        CONSTRAINT "PK_rol_permiso" PRIMARY KEY (rol_id, permiso_id),
        CONSTRAINT "FK_rol_permiso_permiso_permiso_id" FOREIGN KEY (permiso_id) REFERENCES seguridad.permiso (id) ON DELETE RESTRICT,
        CONSTRAINT "FK_rol_permiso_rol_rol_id" FOREIGN KEY (rol_id) REFERENCES seguridad.rol (id) ON DELETE CASCADE
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_alerta_seguridad_estado_generada_utc" ON seguridad.alerta_seguridad (estado, generada_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_alerta_seguridad_incidente_id" ON seguridad.alerta_seguridad (incidente_id);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_bitacora_actividad_fecha_utc" ON seguridad.bitacora_actividad (fecha_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_bitacora_actividad_modulo_origen_fecha_utc" ON seguridad.bitacora_actividad (modulo_origen, fecha_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_bitacora_actividad_usuario_id" ON seguridad.bitacora_actividad (usuario_id);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_evento_seguridad_estado_procesamiento_recibido_utc" ON seguridad.evento_seguridad (estado_procesamiento, recibido_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE UNIQUE INDEX "IX_evento_seguridad_modulo_origen_referencia_externa" ON seguridad.evento_seguridad (modulo_origen, referencia_externa);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_hallazgo_seguridad_estado_severidad" ON seguridad.hallazgo_seguridad (estado, severidad);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE UNIQUE INDEX "IX_hallazgo_seguridad_tipo_referencia" ON seguridad.hallazgo_seguridad (tipo, referencia);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE UNIQUE INDEX "IX_incidente_seguridad_codigo" ON seguridad.incidente_seguridad (codigo);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_incidente_seguridad_estado_severidad" ON seguridad.incidente_seguridad (estado, severidad);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE UNIQUE INDEX "IX_permiso_modulo_codigo" ON seguridad.permiso (modulo, codigo);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_resultado_prueba_seguridad_ejecutada_utc" ON seguridad.resultado_prueba_seguridad (ejecutada_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_rol_permiso_permiso_id" ON seguridad.rol_permiso (permiso_id);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    CREATE INDEX "IX_sesion_usuario_usuario_id_expira_utc" ON seguridad.sesion_usuario (usuario_id, expira_utc);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210014428_CompleteSecuritySchema') THEN
    INSERT INTO "__EFMigrationsHistory" ("MigrationId", "ProductVersion")
    VALUES ('20261210014428_CompleteSecuritySchema', '10.0.16');
    END IF;
END $EF$;
COMMIT;

START TRANSACTION;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210194425_AplicacionesClienteSso') THEN
    CREATE TABLE seguridad.aplicacion_cliente (
        id uuid NOT NULL,
        client_id character varying(60) NOT NULL,
        nombre character varying(120) NOT NULL,
        modulo character varying(10) NOT NULL,
        tipo character varying(15) NOT NULL,
        secreto_hash character varying(100),
        permite_client_credentials boolean NOT NULL,
        permite_authorization_code boolean NOT NULL,
        uris_retorno text[] NOT NULL,
        uris_cierre_sesion text[] NOT NULL,
        url_inicio character varying(300),
        activo boolean NOT NULL,
        creado_utc timestamp with time zone NOT NULL,
        secreto_rotado_utc timestamp with time zone,
        CONSTRAINT "PK_aplicacion_cliente" PRIMARY KEY (id),
        CONSTRAINT ck_aplicacion_secreto CHECK ((tipo = 'CONFIDENCIAL' AND secreto_hash IS NOT NULL) OR (tipo = 'PUBLICA' AND secreto_hash IS NULL AND NOT permite_client_credentials)),
        CONSTRAINT ck_aplicacion_tipo CHECK (tipo IN ('CONFIDENCIAL','PUBLICA'))
    );
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210194425_AplicacionesClienteSso') THEN
    CREATE UNIQUE INDEX "IX_aplicacion_cliente_client_id" ON seguridad.aplicacion_cliente (client_id);
    END IF;
END $EF$;

DO $EF$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM "__EFMigrationsHistory" WHERE "MigrationId" = '20261210194425_AplicacionesClienteSso') THEN
    INSERT INTO "__EFMigrationsHistory" ("MigrationId", "ProductVersion")
    VALUES ('20261210194425_AplicacionesClienteSso', '10.0.16');
    END IF;
END $EF$;
COMMIT;

