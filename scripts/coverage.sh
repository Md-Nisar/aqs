#!/bin/sh
# Runs every test with coverage and prints a Markdown report. Details: target/coverage/html.
# Needs what scripts/test.sh needs, and: rustup component add llvm-tools
set -eu
cd "$(dirname "$0")/.."
out="$PWD/target/coverage"
bin="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
[ -x "$bin/llvm-cov" ] || { echo "run: rustup component add llvm-tools" >&2; exit 1; }
rm -rf "$out/profiles" "$out/html"
mkdir -p "$out/profiles"

# Only this workspace is measured, not its dependencies. Counters are written as they change
# (%c), because the tests kill servers and engines, which then cannot save them at exit.
cat > "$out/rustc" <<'EOF'
#!/bin/sh
exec "$@" -C instrument-coverage -C llvm-args=-runtime-counter-relocation --cfg coverage
EOF
chmod +x "$out/rustc"
export RUSTC_WORKSPACE_WRAPPER="$out/rustc" CARGO_TARGET_DIR="$out/build" CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 LLVM_PROFILE_FILE="$out/profiles/%p%c.profraw"
scripts/test.sh >&2

# A process killed while it starts leaves an unreadable profile.
valid=""
skipped=0
for f in "$out"/profiles/*.profraw; do
  if [ -f "$f" ] && "$bin/llvm-profdata" show "$f" >/dev/null 2>&1; then
    valid="$valid $f"
  else
    skipped=$((skipped + 1))
  fi
done
echo "unreadable coverage profiles skipped: $skipped" >&2
[ -n "$valid" ] || { echo "no valid coverage profiles found" >&2; exit 1; }
# shellcheck disable=SC2086
"$bin/llvm-profdata" merge -sparse $valid -o "$out/all.profdata"
. .dev/env
set -- "$out/build/debug/aqs"
for test in $(cargo test --workspace --no-default-features --no-run --message-format=json 2>/dev/null |
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' | sort -u); do
  set -- "$@" -object "$test"
done
set -- "$@" -instr-profile="$out/all.profdata" -ignore-filename-regex='/tests/|/\.cargo/|/rustc/|/registry/'
"$bin/llvm-cov" show "$@" -format=html -output-dir="$out/html"
"$bin/llvm-cov" export "$@" -summary-only > "$out/summary.json"
python3 - "$out/summary.json" "$PWD/crates/" <<'EOF'
import collections, json, sys

data = json.load(open(sys.argv[1]))["data"][0]
files = {f["filename"].removeprefix(sys.argv[2]): f["summary"]["lines"] for f in data["files"]}
crates = collections.defaultdict(list)
for name, lines in files.items():
    crates[name.split("/")[0]].append(lines)


def row(name, lines):
    count, covered = (sum(l[k] for l in lines) for k in ("count", "covered"))
    print(f"| {name} | {count} | {100 * covered / max(count, 1):.1f}% |")


print("## Test coverage\n\n| Crate | Lines | Covered |\n| --- | --- | --- |")
for name, lines in sorted(crates.items()):
    row(name, lines)
row("**All**", files.values())
print("\n<details><summary>Files, lowest first</summary>\n\n| File | Lines | Covered |\n| --- | --- | --- |")
for name, lines in sorted(files.items(), key=lambda f: f[1]["percent"]):
    row(name, [lines])
print("\n</details>\n\nLines that ran in the test suites. The container test is not included.")
EOF
