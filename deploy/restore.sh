#!/bin/sh
# Replaces the metadata with a backup read from standard input. Stops the server first.
#   deploy/restore.sh < aqs-2026-01-01.dump
set -eu
cd "$(dirname "$0")/.."
dc() { docker compose ${AQS_COMPOSE_ARGS:-} "$@"; }
dump=$(mktemp); trap 'rm -f "$dump"' EXIT
cat > "$dump"
dc up -d --wait postgres
dc exec -T postgres pg_restore --list < "$dump" > /dev/null   # refuse a damaged file early
dc stop server
dc exec -T postgres psql -q -v ON_ERROR_STOP=1 -U postgres \
  -c 'DROP DATABASE IF EXISTS aqs WITH (FORCE)' -c 'CREATE DATABASE aqs OWNER aqs_owner'
dc exec -T postgres pg_restore -U postgres -d aqs --exit-on-error < "$dump"
dc up -d --wait
