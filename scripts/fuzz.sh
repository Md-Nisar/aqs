#!/bin/sh
# Random SQL, damaged files and damaged worker messages, all three at the same time.
#   scripts/fuzz.sh [seed] [seconds]
# The test suites run the same tests for a moment, always with the same seed.
set -eu
cd "$(dirname "$0")/.."
export FUZZ_SEED="${1:-$(date +%s)}" FUZZ_SECONDS="${2:-60}"
echo "FUZZ_SEED=$FUZZ_SEED FUZZ_SECONDS=$FUZZ_SECONDS"
. .dev/env
cargo test --workspace --no-default-features --no-run
run() { # name, package, arguments
  name=$1; package=$2; shift 2
  if cargo test -p "$package" --no-default-features "$@" -- --nocapture > "target/fuzz-$name.log" 2>&1 &&
    grep -q "^test result: ok. 1 passed" "target/fuzz-$name.log"; then
    echo "$name: ok"
  else
    echo "$name: FAILED, see target/fuzz-$name.log"
    grep -A15 panicked "target/fuzz-$name.log" || tail -30 "target/fuzz-$name.log"
    return 1
  fi
}
run sql aqs-worker --test fuzz & sql=$!
run messages aqs-server --lib damaged_streams & messages=$!
failed=0
scripts/test.sh --test datasets damaged_files > target/fuzz-files.log 2>&1 && echo "files: ok" || {
  failed=1; echo "files: FAILED"; grep -A15 panicked target/fuzz-files.log || tail -30 target/fuzz-files.log; }
wait $sql || failed=1
wait $messages || failed=1
exit $failed
