#!/bin/sh
# Replaces the metadata with a backup. The current metadata is only given up once the
# backup has been restored completely next to it; until then the server keeps running.
# Keys that were revoked after the backup work again: see docs/operations.md.
#   deploy/restore.sh backups/aqs-2026-01-01.dump
set -eu
[ $# = 1 ] && [ -r "$1" ] || { echo "usage: $0 <backup file>" >&2; exit 2; }
dc() { docker compose --project-directory "$(dirname "$0")/.." ${AQS_COMPOSE_ARGS:-} "$@"; }
sql() { dc exec -T postgres psql -q -v ON_ERROR_STOP=1 -U postgres "$@" < /dev/null; }
dc up -d --wait postgres
sql -c 'DROP DATABASE IF EXISTS aqs_restore' -c 'CREATE DATABASE aqs_restore OWNER aqs_owner'
if ! dc exec -T postgres pg_restore -U postgres -d aqs_restore --exit-on-error < "$1"; then
  sql -c 'DROP DATABASE aqs_restore'
  echo "the backup cannot be restored; nothing was changed" >&2
  exit 1
fi
dc stop server
sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'aqs'" \
    -c 'DROP DATABASE IF EXISTS aqs_replaced' \
    -c 'BEGIN; ALTER DATABASE aqs RENAME TO aqs_replaced; ALTER DATABASE aqs_restore RENAME TO aqs; COMMIT' > /dev/null
dc up -d --wait
sql -c 'DROP DATABASE aqs_replaced'   # kept if the server does not start with the backup
echo "restored. API keys that were revoked after this backup work again: revoke them now" >&2
