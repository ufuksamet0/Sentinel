#!/bin/bash
# Backup: sqlite file copy + metrics snapshot; plus pg_dump when DATABASE_URL set (server-image binary).
set -euo pipefail
BASE="${BASE_URL:-http://localhost:8090}"
if [ -n "${DATABASE_URL:-}" ]; then
  PGSRV="${PG_CONTAINER:-sentinel-pg}"
  docker exec -e PGPASSWORD=sentinel_dev_only "$PGSRV" pg_dump -U sentinel -d sentineldb -Fc -f /tmp/sentinel-pg.dump
  docker cp "$PGSRV:/tmp/sentinel-pg.dump" /tmp/sentinel-pg.dump
  echo "pg_dump: $(wc -c < /tmp/sentinel-pg.dump) bytes"
  docker exec "$PGSRV" pg_restore --list /tmp/sentinel-pg.dump | grep -cE "TABLE|INDEX"
fi
if [ -n "${SQLITE_PATH:-}" ] && [ -f "$SQLITE_PATH" ]; then
  cp "$SQLITE_PATH" /tmp/sentinel-backup.db
  echo "sqlite: $(wc -c < /tmp/sentinel-backup.db) bytes"
fi
curl -sf "$BASE/metrics" | tee /tmp/sentinel-metrics.json; echo
echo BACKUP_OK
