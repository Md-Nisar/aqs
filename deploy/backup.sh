#!/bin/sh
# Writes a consistent backup of the metadata to a new file that only its owner can read.
#   deploy/backup.sh backups/aqs-$(date +%F).dump
# Datasets are in object storage: protect them with bucket versioning or replication.
# Keep AQS_MASTER_KEY too, but not in the same place.
set -eu
[ $# = 1 ] || { echo "usage: $0 <new file>" >&2; exit 2; }
[ ! -e "$1" ] || { echo "$1 exists already" >&2; exit 1; }
umask 077
part="$1.part"; trap 'rm -f "$part"' EXIT
docker compose --project-directory "$(dirname "$0")/.." ${AQS_COMPOSE_ARGS:-} exec -T postgres pg_dump -U postgres -Fc aqs > "$part"
mv "$part" "$1"   # the name appears only once the backup is complete
