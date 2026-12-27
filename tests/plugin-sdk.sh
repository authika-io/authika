#!/usr/bin/env bash
# Compile the pinned guest against this checkout's contract as well as its own.
set -euo pipefail
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
bash tests/checkout-sdk.sh rust "$out/rust"
sdk="$out/rust/plugin"
rustc --edition 2021 --crate-name plugin_contract --crate-type rlib \
    crates/plugin-contract/src/lib.rs -o "$out/libplugin_contract.rlib"
rustc --edition 2021 --test "$sdk/src/lib.rs" \
    --extern "plugin_contract=$out/libplugin_contract.rlib" -o "$out/compat"
"$out/compat"
cargo build --manifest-path "$sdk/Cargo.toml" --locked --release \
    --example minimal --target wasm32-unknown-unknown --target-dir "$sdk/target"
(cd "$sdk" && node verify.mjs)
