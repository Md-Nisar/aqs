#!/bin/sh
# Writes .env (or the file you name) with fresh random secrets, readable only by its owner. Never replaces an
# existing file: without its master key, stored SQL text cannot be read again.
set -eu
root="$(dirname "$0")/.."
out="${1:-$root/.env}"
umask 077
[ ! -e "$out" ] || { echo "$out exists already; keep it, or move it away first" >&2; exit 1; }
random() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
while IFS= read -r line; do
  case "$line" in
    AQS_MASTER_KEY=) echo "$line$(random 32)" ;;
    S3_ACCESS_KEY=) echo "$line$(random 10)" ;;
    *=) echo "$line$(random 24)" ;;
    *) echo "$line" ;;
  esac
done < "$root/.env.example" > "$out.new"
mv "$out.new" "$out"
