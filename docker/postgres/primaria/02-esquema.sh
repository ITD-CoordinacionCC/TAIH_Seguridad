#!/bin/sh
# Aplica las migraciones EF Core (script idempotente) y crea la cuenta de runtime de la API.
# Sin "set -u": el entrypoint de postgres ejecuta este archivo con "source" si no es ejecutable.
set -e

SCRIPT=/esquema/hospital_seguridad_migrations.sql

# El script generado por EF Core trae BOM UTF-8; psql no lo acepta, así que se quita.
if [ "$(head -c 3 "$SCRIPT" | od -An -tx1 | tr -d ' \n')" = "efbbbf" ]; then
  tail -c +4 "$SCRIPT"
else
  cat "$SCRIPT"
fi | psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB"

# Cuenta de la API: solo DML sobre el esquema seguridad, sin permisos DDL.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     --set=pass="$APP_DB_PASSWORD" --set=db="$POSTGRES_DB" <<'EOSQL'
CREATE ROLE seguridad_app WITH LOGIN PASSWORD :'pass';
GRANT CONNECT ON DATABASE :"db" TO seguridad_app;
GRANT USAGE ON SCHEMA seguridad TO seguridad_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA seguridad TO seguridad_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA seguridad TO seguridad_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA seguridad GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO seguridad_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA seguridad GRANT USAGE, SELECT ON SEQUENCES TO seguridad_app;
EOSQL
