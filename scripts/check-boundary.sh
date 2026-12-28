#!/bin/sh
# Only aqs-worker, and the entry point that starts it, may link DuckDB.
set -eu
for crate in aqs-core aqs-protocol aqs-store aqs-server; do
  if cargo tree -p "$crate" -e normal,build --prefix none | grep -q '^libduckdb-sys '; then
    echo "$crate depends on DuckDB; only aqs-worker may" >&2
    exit 1
  fi
done
echo "trust boundary holds"
