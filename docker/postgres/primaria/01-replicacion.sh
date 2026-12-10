#!/bin/sh
# Prepara la base primaria para la replicación en streaming.
# Corre una sola vez, cuando el volumen de datos está vacío.
# Sin "set -u": el entrypoint de postgres ejecuta este archivo con "source" si no es ejecutable.
set -e

# La contraseña va como variable de psql (:'pass'), nunca concatenada en el SQL.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     --set=pass="$REPLICACION_PASSWORD" <<'EOSQL'
CREATE ROLE replicador WITH REPLICATION LOGIN PASSWORD :'pass';
EOSQL

# Solo la cuenta replicador puede abrir conexiones de replicación.
echo "host replication replicador all scram-sha-256" >> "$PGDATA/pg_hba.conf"
