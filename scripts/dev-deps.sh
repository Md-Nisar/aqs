#!/bin/sh
# Fetches what the development loop and CI need into .dev/ (Linux x86-64):
#   * the official libduckdb, so that DuckDB is not compiled from source every time
#   * the signed httpfs extension
# Then: . .dev/env
set -eu
cd "$(dirname "$0")/.."
mkdir -p .dev/duckdb
fetch() { # url sha256 file
  if ! echo "$2  $3" | sha256sum -c --status 2>/dev/null; then
    curl -fsSL "$1" | $4 > "$3"
    echo "$2  $3" | sha256sum -c -
  fi
}
fetch https://registry.npmjs.org/@duckdb/node-bindings-linux-x64/-/node-bindings-linux-x64-2.0.1-r.2.tgz \
  8c21ed8e6016bda56658332f00cc3c36c9fe37950a18ce5fd25d963d848e2b8b .dev/duckdb/libduckdb.so "tar -xzO package/libduckdb.so"
fetch https://extensions.duckdb.org/v2.0.1/linux_amd64/httpfs.duckdb_extension.gz \
  b66f800b84197768a9cc4d65c293d824c94f37f04b3d640c970d2e79aad8f7b0 .dev/httpfs.duckdb_extension gunzip
cat > .dev/env <<EOF
export DUCKDB_LIB_DIR="$PWD/.dev/duckdb"
export RUSTFLAGS="-C link-arg=-Wl,-rpath,$PWD/.dev/duckdb"
export AQS_HTTPFS_EXTENSION="$PWD/.dev/httpfs.duckdb_extension"
export AQS_TEST_PG=postgres://postgres@127.0.0.1:55432
export AQS_TEST_S3=http://127.0.0.1:19000
export SQLX_OFFLINE=true
EOF
echo "Ready. Run: . .dev/env"
