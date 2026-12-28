#!/bin/sh
# Writes a consistent backup of the metadata to standard output.
#   deploy/backup.sh > aqs-$(date +%F).dump
# Datasets are in object storage: protect them with bucket versioning or replication.
# Keep AQS_MASTER_KEY too, but not in the same place.
set -eu
cd "$(dirname "$0")/.."
exec docker compose ${AQS_COMPOSE_ARGS:-} exec -T postgres pg_dump -U postgres -Fc aqs
