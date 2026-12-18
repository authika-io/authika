#!/usr/bin/env bash
# Run from a checkout with the pinned Rust compiler and llvm-tools-preview.
set -euo pipefail
cd "$(dirname "$0")/.."
host=$(rustc -vV | sed -n 's/^host: //p')
bin="$(rustc --print sysroot)/lib/rustlib/$host/bin"
for tool in llvm-cov llvm-profdata; do
    if [[ ! -x "$bin/$tool" ]]; then
        echo 'Missing matching LLVM tools. Run rustup component add llvm-tools-preview.' >&2
        exit 1
    fi
done

mkdir -p target/coverage
run=$(mktemp -d "$PWD/target/coverage/run.XXXXXXXX")
export LLVM_PROFILE_FILE="$run/%p-%m.profraw"
export CARGO_TARGET_DIR="$PWD/target/coverage/build"
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="-C instrument-coverage"
rustc -vV > "$run/compiler.txt"

# Cargo reports the actual test executable paths, including hashed output names.
cargo test --locked --workspace --all-targets --target "$host" \
    --message-format=json-render-diagnostics | tee "$run/messages" | \
    python3 -c 'import sys
for line in sys.stdin:
    if not line.startswith("{"):
        print(line, end="")'
python3 - "$run/messages" > "$run/objects" <<'PY'
import json
import sys
from pathlib import Path

objects = set()
with open(sys.argv[1], encoding="utf-8") as messages:
    for line in messages:
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (item.get("reason") == "compiler-artifact" and item["profile"]["test"]
                and item.get("executable") and Path(item["target"]["src_path"]).is_relative_to(Path.cwd())):
            objects.add(item["executable"])
if not objects:
    raise SystemExit("No workspace test binaries recorded")
for obj in sorted(objects):
    print(obj)
PY

objects=()
while IFS= read -r path; do
    if (( ${#objects[@]} == 0 )); then
        objects+=("$path")
    else
        objects+=("-object" "$path")
    fi
done < "$run/objects"
"$bin/llvm-profdata" merge -sparse "$run"/*.profraw -o "$run/merged.profdata"
args=("${objects[@]}" "-instr-profile=$run/merged.profdata" \
    '-ignore-filename-regex=(/rustc/|/\.cargo/|/registry/src/|/target/)')
"$bin/llvm-cov" report "${args[@]}" | tee "$run/summary.txt"
"$bin/llvm-cov" export "${args[@]}" -format=lcov > "$run/lcov.info"
grep -q '^SF:' "$run/lcov.info"
printf 'Coverage report directory: %s\n' "$run"
