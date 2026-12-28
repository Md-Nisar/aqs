#!/bin/sh
# Only aqs-worker, and the entry point that starts it, may link DuckDB.
set -eu
links_duckdb() {
  # A separate step, so that a failing cargo is not taken for "no match".
  tree=$(cargo tree -p "$1" -e normal,build --prefix none)
  echo "$tree" | grep -q '^libduckdb-sys '
}
cargo tree -p aqs-worker > /dev/null
links_duckdb aqs-worker || { echo "aqs-worker does not link DuckDB: this check is broken" >&2; exit 1; }
for crate in aqs-core aqs-protocol aqs-store aqs-server; do
  cargo tree -p "$crate" > /dev/null
  if links_duckdb "$crate"; then
    echo "$crate depends on DuckDB; only aqs-worker may" >&2
    exit 1
  fi
done
echo "trust boundary holds"
