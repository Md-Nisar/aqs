#!/bin/sh
# Runs every test against real dependencies. Needs scripts/dev-deps.sh and Docker.
set -eu
cd "$(dirname "$0")/.."
[ -f .dev/env ] || scripts/dev-deps.sh
. .dev/env
docker compose -f compose.dev.yaml up -d --wait
cargo build -p aqs-cli --no-default-features
for i in 1 2 3 4 5 6 7 8 9 10; do
  AQS_STORAGE__BUCKET=aqs AQS_STORAGE__ENDPOINT=$AQS_TEST_S3 AQS_STORAGE__ALLOW_HTTP=true \
  AQS_STORAGE__ACCESS_KEY_ID=aqsadmin AQS_STORAGE__SECRET_ACCESS_KEY=aqsadminsecret \
    cargo run -q -p aqs-cli --no-default-features -- create-bucket && break
  [ "$i" = 10 ] && exit 1
  sleep 1
done
exec cargo test --workspace --no-default-features --no-fail-fast "$@" -- --test-threads 2
