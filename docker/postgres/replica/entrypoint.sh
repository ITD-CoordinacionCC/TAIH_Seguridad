#!/bin/sh
# Réplica de solo lectura (hot standby). La primera vez copia la primaria con pg_basebackup;
# después solo arranca y sigue recibiendo los cambios por streaming.
set -eu

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  echo "Esperando a la base primaria ($PRIMARIA_HOST)..."
  until pg_isready -h "$PRIMARIA_HOST" -p 5432 -U replicador -q; do sleep 2; done

  mkdir -p "$PGDATA"
  chown postgres:postgres "$PGDATA"
  chmod 700 "$PGDATA"

  echo "Copiando la primaria con pg_basebackup..."
  # -R escribe standby.signal y primary_conninfo: el servidor arranca como réplica.
  su-exec postgres env PGPASSWORD="$REPLICACION_PASSWORD" \
    pg_basebackup -h "$PRIMARIA_HOST" -p 5432 -U replicador -D "$PGDATA" -X stream -R
fi

exec docker-entrypoint.sh postgres -c hot_standby=on
