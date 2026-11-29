#!/bin/bash
# Sentinel backup: PG dump with SERVER-IMAGE binary (version match) + live counts.
set -euo pipefail
PGURL="${DATABASE_URL:-}"
if [ -z "$PGURL" ]; then echo "DATABASE_URL required"; exit 2; fi
PGSRV="${PG_CONTAINER:-sentinel-pg}"
OUT="${OUT:-/tmp/sentinel-pg.dump}"
docker exec -e PGPASSWORD=sentinel_dev_only "$PGSRV" pg_dump -U sentinel -d sentineldb -Fc -f /tmp/sentinel-pg.dump
docker cp "$PGSRV:/tmp/sentinel-pg.dump" "$OUT"
echo "dump: $(wc -c < "$OUT") bytes"
docker exec "$PGSRV" pg_restore --list /tmp/sentinel-pg.dump | grep -cE "TABLE|INDEX"
echo BACKUP_OK
